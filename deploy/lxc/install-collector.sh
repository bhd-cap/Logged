#!/usr/bin/env bash
# Install the Logged collector on a Debian/Ubuntu LXC (Proxmox) or VM.
#   sudo LOGGED_URL=https://logged.example.com LOGGED_TOKEN=lgc_... bash install-collector.sh
# The binary is downloaded from your Logged server (/downloads/, served by the server
# image) and checked against its published SHA-256.
# Optional: LOGGED_BINARY=/path/to/logged-collector (offline install)
#           LOGGED_DOWNLOAD_URL=<base URL> to download from somewhere else
#           LOGGED_CF_ACCESS_CLIENT_ID / LOGGED_CF_ACCESS_CLIENT_SECRET: a Cloudflare
#           Access service token, when the server is behind Access (docs/DEPLOYMENT.md)
set -euo pipefail
LOGGED_URL="${LOGGED_URL:?LOGGED_URL is required}"
LOGGED_TOKEN="${LOGGED_TOKEN:?LOGGED_TOKEN is required}"
ARCH="$(uname -m)"; case "$ARCH" in x86_64) ARCH=amd64;; aarch64|arm64) ARCH=arm64;; armv7l|armv6l) ARCH=arm;; *) echo "unsupported arch $ARCH"; exit 1;; esac

[ "$(id -u)" -eq 0 ] || { echo "run as root"; exit 1; }
id logged >/dev/null 2>&1 || useradd --system --home /var/lib/logged --shell /usr/sbin/nologin logged
install -d -o logged -g logged -m 0750 /var/lib/logged
install -d -m 0755 /etc/logged

if [ -n "${LOGGED_BINARY:-}" ]; then
  install -m 0755 "$LOGGED_BINARY" /usr/local/bin/logged-collector
else
  BASE="${LOGGED_DOWNLOAD_URL:-${LOGGED_URL%/}/downloads}"
  URL="${BASE}/logged-collector-linux-${ARCH}"
  # Access service token headers from a file, so the secret isn't on a command line
  HDRS="$(mktemp)"; trap 'rm -f "$HDRS"' EXIT; chmod 0600 "$HDRS"
  if [ -n "${LOGGED_CF_ACCESS_CLIENT_ID:-}" ]; then
    printf 'CF-Access-Client-Id: %s\nCF-Access-Client-Secret: %s\n' "$LOGGED_CF_ACCESS_CLIENT_ID" "${LOGGED_CF_ACCESS_CLIENT_SECRET:?set LOGGED_CF_ACCESS_CLIENT_SECRET too}" > "$HDRS"
  fi
  echo "Downloading $URL"
  curl -fsSL --proto '=https' -H @"$HDRS" "$URL" -o /usr/local/bin/logged-collector.new
  WANT="$(curl -fsSL --proto '=https' -H @"$HDRS" "${URL}.sha256" | awk '{print $1}')"
  GOT="$(sha256sum /usr/local/bin/logged-collector.new | awk '{print $1}')"
  if [ -z "$WANT" ] || [ "$WANT" != "$GOT" ]; then
    rm -f /usr/local/bin/logged-collector.new
    echo "checksum mismatch for $URL (expected '${WANT}', got '${GOT}')"; exit 1
  fi
  chmod 0755 /usr/local/bin/logged-collector.new
  mv /usr/local/bin/logged-collector.new /usr/local/bin/logged-collector
fi

umask 077
cat > /etc/logged/collector.env <<ENV
LOGGED_URL=${LOGGED_URL}
LOGGED_TOKEN=${LOGGED_TOKEN}
ENV
if [ -n "${LOGGED_CF_ACCESS_CLIENT_ID:-}" ]; then
  printf 'LOGGED_CF_ACCESS_CLIENT_ID=%s\nLOGGED_CF_ACCESS_CLIENT_SECRET=%s\n' "$LOGGED_CF_ACCESS_CLIENT_ID" "$LOGGED_CF_ACCESS_CLIENT_SECRET" >> /etc/logged/collector.env
fi
chown root:logged /etc/logged/collector.env; chmod 0640 /etc/logged/collector.env
if [ ! -f /etc/logged/collector.yaml ]; then
  cat > /etc/logged/collector.yaml <<'YAML'
cloud: {flush_interval: 2s}
spool: {dir: /var/lib/logged, max_bytes: 20GB}
health: {listen: "0.0.0.0:9601"}
inputs:
  - {name: syslog-udp, type: syslog, protocol: udp, listen: "0.0.0.0:514"}
  - {name: syslog-tcp, type: syslog, protocol: tcp, listen: "0.0.0.0:514"}
  - {name: netflow, type: netflow, listen: "0.0.0.0:2055"}
  - {name: http, type: http, listen: "0.0.0.0:8088"}
YAML
fi
chmod 0644 /etc/logged/collector.yaml

# Keep in sync with deploy/lxc/logged-collector.service
cat > /etc/systemd/system/logged-collector.service <<'UNIT'
[Unit]
Description=Logged on-site collector
Documentation=https://github.com/bhd-cap/Logged
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=logged
Group=logged
EnvironmentFile=-/etc/logged/collector.env
ExecStart=/usr/local/bin/logged-collector -config /etc/logged/collector.yaml
Restart=always
RestartSec=5
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
ReadWritePaths=/var/lib/logged
ReadOnlyPaths=/etc/logged
LimitNOFILE=65536

[Install]
WantedBy=multi-user.target
UNIT
chmod 0644 /etc/systemd/system/logged-collector.service
set -a; . /etc/logged/collector.env; set +a
/usr/local/bin/logged-collector -config /etc/logged/collector.yaml -check
systemctl daemon-reload
systemctl enable --now logged-collector
sleep 2
systemctl --no-pager status logged-collector | head -5
echo "Status: curl -s http://127.0.0.1:9601/status"
