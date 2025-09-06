# syntax=docker/dockerfile:1.7
FROM golang:1.22-bookworm AS build
WORKDIR /src

# Cache deps
COPY go.mod go.sum ./
RUN --mount=type=cache,target=/go/pkg/mod go mod download

# Build
COPY . .
RUN --mount=type=cache,target=/root/.cache/go-build \
  CGO_ENABLED=0 GOOS=linux GOARCH=amd64 \
  go build -trimpath -ldflags="-s -w" -o /out/flsproxy ./...

# Final stage: tiny, non-root
FROM gcr.io/distroless/static:nonroot
ENV PORT=8080
EXPOSE 8080
USER nonroot:nonroot
COPY --from=build /out/flsproxy /flsproxy
ENTRYPOINT ["/flsproxy"]
