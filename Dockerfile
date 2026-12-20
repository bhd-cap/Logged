# syntax=docker/dockerfile:1
# Cloud server: builds the dashboard, embeds it, and ships one static binary
# plus the collector builds it hands out.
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
# VERSION is what collectors compare against their target: pass `git describe`
# (CI does: --build-arg VERSION="$(git describe --tags --always --dirty)").
ARG VERSION=dev
# RELEASE_PUBKEY: base64 ed25519 release key(s), comma-separated, compiled into the
# server and the collectors. With the release_key build secret
# (--secret id=release_key,src=release.key) the collector builds are signed and,
# if RELEASE_PUBKEY is empty, the key is derived from the secret. The secret is
# never written to an image layer. The collector binaries go to /downloads/
# (install-collector.sh, self-update).
ARG RELEASE_PUBKEY=
RUN --mount=type=secret,id=release_key \
    set -eu; \
    CGO_ENABLED=0 go build -trimpath -o /tmp/logged-release ./cmd/logged-release; \
    KEY=/run/secrets/release_key; PUB="${RELEASE_PUBKEY}"; \
    if [ -z "$PUB" ] && [ -s "$KEY" ]; then PUB="$(/tmp/logged-release pubkey -key "$KEY")"; fi; \
    LDFLAGS="-s -w -X main.version=${VERSION} -X github.com/bhd-cap/logged/internal/release.PublicKeys=${PUB}"; \
    CGO_ENABLED=0 go build -trimpath -ldflags "$LDFLAGS" -o /out/logged-server ./cmd/logged-server; \
    mkdir -p /out/downloads /out/releases; \
    for a in amd64 arm64 arm; do \
      CGO_ENABLED=0 GOOS=linux GOARCH=$a go build -trimpath -ldflags "$LDFLAGS" -o /out/downloads/logged-collector-linux-$a ./cmd/logged-collector; \
      (cd /out/downloads && sha256sum logged-collector-linux-$a > logged-collector-linux-$a.sha256); \
      if [ -s "$KEY" ]; then \
        /tmp/logged-release sign -key "$KEY" -version "${VERSION}" -arch $a /out/downloads/logged-collector-linux-$a; \
        /tmp/logged-release verify -pubkey "$PUB" /out/downloads/logged-collector-linux-$a; \
      fi; \
    done; \
    cp deploy/lxc/install-collector.sh /out/downloads/install-collector.sh

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/logged-server /usr/local/bin/logged-server
COPY --from=build /out/downloads /usr/share/logged/downloads
# Signed collector builds by version (self-update); mount a volume here to keep
# earlier versions across server upgrades.
COPY --from=build --chown=nonroot:nonroot /out/releases /var/lib/logged/releases
USER nonroot:nonroot
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=5s --start-period=30s CMD ["/usr/local/bin/logged-server", "-healthcheck"]
ENTRYPOINT ["/usr/local/bin/logged-server"]
