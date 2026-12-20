#!/usr/bin/env bash
# Install the Logged collector on a Debian/Ubuntu LXC (Proxmox) or VM.
#   sudo LOGGED_URL=https://logged.example.com LOGGED_TOKEN=lgc_... bash install-collector.sh
# The binary is downloaded from your Logged server (/downloads/, served by the server
# image) and checked against its published SHA-256. It is installed to
# /var/lib/logged/bin (writable by the service, so the collector can update itself
# with builds signed by the release key; /usr/local/bin/logged-collector links there).
# Optional: LOGGED_BINARY=/path/to/logged-collector (offline install)
#           LOGGED_DOWNLOAD_URL=<base URL> to download from somewhere else
set -euo pipefail
LOGGED_URL="${LOGGED_URL:?LOGGED_URL is required}"
LOGGED_TOKEN="${LOGGED_TOKEN:?LOGGED_TOKEN is required}"
ARCH="$(uname -m)"; case "$ARCH" in x86_64) ARCH=amd64;; aarch64|arm64) ARCH=arm64;; armv7l|armv6l) ARCH=arm;; *) echo "unsupported arch $ARCH"; exit 1;; esac

[ "$(id -u)" -eq 0 ] || { echo "run as root"; exit 1; }
id logged >/dev/null 2>&1 || useradd --system --home /var/lib/logged --shell /usr/sbin/nologin logged
install -d -o logged -g logged -m 0750 /var/lib/logged
install -d -o logged -g logged -m 0755 /var/lib/logged/bin
install -d -m 0755 /etc/logged
BIN=/var/lib/logged/bin/logged-collector

if [ -n "${LOGGED_BINARY:-}" ]; then
  install -o logged -g logged -m 0755 "$LOGGED_BINARY" "$BIN.new"
else
  BASE="${LOGGED_DOWNLOAD_URL:-${LOGGED_URL%/}/downloads}"
  URL="${BASE}/logged-collector-linux-${ARCH}"
  echo "Downloading $URL"
  curl -fsSL --proto '=https' "$URL" -o "$BIN.new"
  WANT="$(curl -fsSL --proto '=https' "${URL}.sha256" | awk '{print $1}')"
  GOT="$(sha256sum "$BIN.new" | awk '{print $1}')"
  if [ -z "$WANT" ] || [ "$WANT" != "$GOT" ]; then
    rm -f "$BIN.new"
    echo "checksum mismatch for $URL (expected '${WANT}', got '${GOT}')"; exit 1
  fi
  chown logged:logged "$BIN.new"; chmod 0755 "$BIN.new"
fi
# keep the running build for manual rollback, then swap
[ -f "$BIN" ] && cp -a "$BIN" "$BIN.prev"
mv "$BIN.new" "$BIN"
# earlier installs ran /usr/local/bin/logged-collector, which the service cannot replace
if [ -f /usr/local/bin/logged-collector ] && [ ! -L /usr/local/bin/logged-collector ]; then
  rm -f /usr/local/bin/logged-collector /usr/local/bin/logged-collector.prev
fi
ln -sfn "$BIN" /usr/local/bin/logged-collector

umask 077
cat > /etc/logged/collector.env <<ENV
LOGGED_URL=${LOGGED_URL}
LOGGED_TOKEN=${LOGGED_TOKEN}
ENV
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
# The binary lives under /var/lib/logged so the service can replace it with a
# signed update (ProtectSystem=strict leaves only ReadWritePaths writable).
ExecStart=/var/lib/logged/bin/logged-collector -config /etc/logged/collector.yaml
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
"$BIN" -config /etc/logged/collector.yaml -check
systemctl daemon-reload
systemctl enable logged-collector
systemctl restart logged-collector
sleep 2
systemctl --no-pager status logged-collector | head -5
echo "Status: curl -s http://127.0.0.1:9601/status"
