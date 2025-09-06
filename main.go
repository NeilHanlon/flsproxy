package main

import (
	// "bufio"
	"bytes"
	"context"
	// "crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/textproto"
	"net/url"
	"os"
	"strings"
	"time"
)

type FLSReq struct {
	Cmd        string `json:"cmd"`
	URL        string `json:"url"`
	MaxTimeout int    `json:"maxTimeout,omitempty"`
}

type FLSResp struct {
	Status   string `json:"status"`
	Message  string `json:"message"`
	Solution struct {
		URL       string            `json:"url"`
		Status    int               `json:"status"`
		Cookies   []any             `json:"cookies"`
		UserAgent string            `json:"userAgent"`
		Headers   map[string]string `json:"headers"`
		Response  string            `json:"response"`
	} `json:"solution"`
}

func main() {
	port := getenv("PORT", "8080")
	flsEndpoint := getenv("FLS_ENDPOINT", "http://localhost:8191/v1")
	mitm := getenv("MITM", "") != "" // leave off unless you install a trusted CA cert

	// Transport for proxying normal HTTP(S) requests.
	transport := &http.Transport{
		Proxy:                 nil,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          200,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: 2 * time.Second,
		// If you implement MITM, you would set a custom Dial/TLS handshake here.
	}

	proxy := &http.Server{
		Addr: ":" + port,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			// Handle HTTPS tunnels.
			if r.Method == http.MethodConnect {
				if !mitm {
					handleConnectTunnel(w, r) // pure tunnel; cannot use FLS
					return
				}
				// MITM mode would go here (terminate TLS with your CA and proxy upstream).
				http.Error(w, "MITM not implemented in this example", http.StatusNotImplemented)
				return
			}

			// Forward-proxy requests arrive in absolute-form. If not, try to fix up.
			target := r.URL
			if !target.IsAbs() {
				u, err := url.ParseRequestURI(r.RequestURI)
				if err == nil && u.IsAbs() {
					target = u
				}
			}
			if !target.IsAbs() {
				http.Error(w, "proxy requires absolute-form URL", http.StatusBadRequest)
				return
			}

			// Create upstream request (copy headers, but normalize hop-by-hop).
			outReq := r.Clone(r.Context())
			outReq.RequestURI = "" // required by net/http client
			outReq.URL = target
			cleanHopHeaders(outReq.Header)

			// Optional tracing/logging.
			trace := &httptrace.ClientTrace{
				GotFirstResponseByte: func() { log.Printf("Recv first byte from %s", target.Host) },
			}
			outReq = outReq.WithContext(httptrace.WithClientTrace(outReq.Context(), trace))

			resp, err := transport.RoundTrip(outReq)
			if err != nil {
				http.Error(w, fmt.Sprintf("upstream error: %v", err), http.StatusBadGateway)
				return
			}
			defer resp.Body.Close()

			// If we hit a CF/anti-bot wall and you want to try FLS, detect it and fetch via FLS.
			if looksLikeChallenge(resp) {
				bodySolved, hdrs, status, flsErr := fetchViaFLS(r.Context(), flsEndpoint, target.String())
				if flsErr != nil {
					http.Error(w, fmt.Sprintf("FLS error: %v", flsErr), http.StatusBadGateway)
					return
				}
				for k, v := range hdrs {
					for _, vv := range v {
						w.Header().Add(k, vv)
					}
				}
				w.WriteHeader(status)
				_, _ = w.Write(bodySolved)
				return
			}

			// Normal path: relay response transparently.
			copyHeaders(w.Header(), resp.Header)
			w.WriteHeader(resp.StatusCode)
			w.Header().Add("X-Shrug", "debug=true")
			_, _ = io.Copy(w, resp.Body)
		}),
		ReadHeaderTimeout: 10 * time.Second,
	}

	log.Printf("HTTP forward proxy on :%s (FLS: %s)", port, flsEndpoint)
	if err := proxy.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		log.Fatalf("proxy error: %v", err)
	}
}

func getenv(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

func cleanHopHeaders(h http.Header) {
	// Remove hop-by-hop headers per RFC 7230 §6.1.
	for _, k := range []string{
		"Connection", "Proxy-Connection", "Keep-Alive", "Proxy-Authenticate",
		"Proxy-Authorization", "Te", "Trailer", "Transfer-Encoding", "Upgrade",
	} {
		h.Del(k)
	}
	// Remove headers listed in Connection.
	if c := h.Get("Connection"); c != "" {
		for _, f := range strings.Split(c, ",") {
			h.Del(textproto.CanonicalMIMEHeaderKey(strings.TrimSpace(f)))
		}
	}
}

func copyHeaders(dst, src http.Header) {
	for k, vv := range src {
		for _, v := range vv {
			dst.Add(k, v)
		}
	}
}

func handleConnectTunnel(w http.ResponseWriter, r *http.Request) {
	// Raw TCP tunnel for HTTPS.
	hij, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "hijacking not supported", http.StatusInternalServerError)
		return
	}
	clientConn, clientRw, err := hij.Hijack()
	if err != nil {
		http.Error(w, err.Error(), http.StatusServiceUnavailable)
		return
	}
	defer clientConn.Close()

	targetConn, err := net.DialTimeout("tcp", r.Host, 10*time.Second)
	if err != nil {
		_, _ = clientRw.WriteString("HTTP/1.1 502 Bad Gateway\r\n\r\n")
		_ = clientRw.Flush()
		return
	}
	defer targetConn.Close()

	_, _ = clientRw.WriteString("HTTP/1.1 200 Connection Established\r\n\r\n")
	_ = clientRw.Flush()

	errc := make(chan error, 2)
	go func() { _, e := io.Copy(targetConn, clientConn); errc <- e }()
	go func() { _, e := io.Copy(clientConn, targetConn); errc <- e }()
	<-errc // exit when either side closes
}

func looksLikeChallenge(resp *http.Response) bool {
	if resp.StatusCode == 403 || resp.StatusCode == 503 {
		// Heuristics for CF/BotFight. You can refine with Set-Cookie or Server headers.
		if strings.Contains(strings.ToLower(resp.Header.Get("Server")), "cloudflare") ||
			strings.Contains(strings.ToLower(resp.Header.Get("Set-Cookie")), "__cf") {
			return true
		}
	}
	return false
}

func fetchViaFLS(ctx context.Context, flsEndpoint, targetURL string) ([]byte, http.Header, int, error) {
	payload, _ := json.Marshal(FLSReq{
		Cmd:        "request.get",
		URL:        targetURL,
		MaxTimeout: 60000,
	})
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, flsEndpoint, bytes.NewReader(payload))
	req.Header.Set("Content-Type", "application/json")

	client := &http.Client{Timeout: 70 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return nil, nil, 0, err
	}
	defer resp.Body.Close()

	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, nil, 0, err
	}
	var fr FLSResp
	if err := json.Unmarshal(raw, &fr); err != nil {
		return nil, nil, 0, fmt.Errorf("unmarshal: %w", err)
	}
	if fr.Solution.Response == "" {
		return nil, nil, 0, fmt.Errorf("no response from FLS (%s)", fr.Status)
	}

	// Minimal headers; you may propagate more from fr.Solution.Headers.
	h := http.Header{}
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("X-Shrug", "debug:fls=true")
	return []byte(fr.Solution.Response), h, fr.Solution.Status, nil
}
