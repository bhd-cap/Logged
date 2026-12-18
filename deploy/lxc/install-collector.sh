#!/usr/bin/env bash
# Install the Logged collector on a Debian/Ubuntu LXC (Proxmox) or VM.
#   sudo LOGGED_URL=https://logged.blackhawk11.com LOGGED_TOKEN=lgc_... bash install-collector.sh
# Optional: LOGGED_VERSION=1.0.0  LOGGED_BINARY=/path/to/logged-collector (offline install)
set -euo pipefail
LOGGED_URL="${LOGGED_URL:?LOGGED_URL is required}"
LOGGED_TOKEN="${LOGGED_TOKEN:?LOGGED_TOKEN is required}"
VERSION="${LOGGED_VERSION:-latest}"
ARCH="$(uname -m)"; case "$ARCH" in x86_64) ARCH=amd64;; aarch64|arm64) ARCH=arm64;; *) echo "unsupported arch $ARCH"; exit 1;; esac

[ "$(id -u)" -eq 0 ] || { echo "run as root"; exit 1; }
id logged >/dev/null 2>&1 || useradd --system --home /var/lib/logged --shell /usr/sbin/nologin logged
install -d -o logged -g logged -m 0750 /var/lib/logged
install -d -m 0755 /etc/logged

if [ -n "${LOGGED_BINARY:-}" ]; then
  install -m 0755 "$LOGGED_BINARY" /usr/local/bin/logged-collector
else
  if [ "$VERSION" = latest ]; then
    URL="https://github.com/bhd-cap/Logged/releases/latest/download/logged-collector-linux-${ARCH}"
  else
    URL="https://github.com/bhd-cap/Logged/releases/download/v${VERSION}/logged-collector-linux-${ARCH}"
  fi
  echo "Downloading $URL"
  curl -fsSL "$URL" -o /usr/local/bin/logged-collector.new
  chmod 0755 /usr/local/bin/logged-collector.new
  mv /usr/local/bin/logged-collector.new /usr/local/bin/logged-collector
fi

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

SRC_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
if [ -f "$SRC_DIR/logged-collector.service" ]; then
  install -m 0644 "$SRC_DIR/logged-collector.service" /etc/systemd/system/logged-collector.service
else
  curl -fsSL "https://raw.githubusercontent.com/bhd-cap/Logged/main/deploy/lxc/logged-collector.service" -o /etc/systemd/system/logged-collector.service
fi
set -a; . /etc/logged/collector.env; set +a
/usr/local/bin/logged-collector -config /etc/logged/collector.yaml -check
systemctl daemon-reload
systemctl enable --now logged-collector
sleep 2
systemctl --no-pager status logged-collector | head -5
echo "Status: curl -s http://127.0.0.1:9601/status"
