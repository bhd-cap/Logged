# syntax=docker/dockerfile:1
# Cloud server: builds the dashboard, embeds it, and ships one static binary.
FROM node:22-alpine AS web
WORKDIR /web
COPY web/package.json web/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY web/ ./
RUN npm run build

FROM golang:1.26-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
COPY --from=web /web/dist ./internal/webui/dist
ARG VERSION=1.0.0
RUN CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.version=${VERSION}" -o /out/logged-server ./cmd/logged-server
# Collector binaries the server hands out at /downloads/ (used by deploy/lxc/install-collector.sh)
RUN for a in amd64 arm64 arm; do \
      CGO_ENABLED=0 GOOS=linux GOARCH=$a go build -trimpath -ldflags "-s -w -X main.version=${VERSION}" -o /out/downloads/logged-collector-linux-$a ./cmd/logged-collector && \
      (cd /out/downloads && sha256sum logged-collector-linux-$a > logged-collector-linux-$a.sha256); \
    done && cp deploy/lxc/install-collector.sh /out/downloads/install-collector.sh

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/logged-server /usr/local/bin/logged-server
COPY --from=build /out/downloads /usr/share/logged/downloads
USER nonroot:nonroot
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=5s --start-period=30s CMD ["/usr/local/bin/logged-server", "-healthcheck"]
ENTRYPOINT ["/usr/local/bin/logged-server"]
