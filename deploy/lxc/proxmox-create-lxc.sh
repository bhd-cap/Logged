#!/usr/bin/env bash
# Create a small Debian 12 LXC on a Proxmox host and install the collector in it.
#   LOGGED_URL=... LOGGED_TOKEN=... ./proxmox-create-lxc.sh <ctid> <bridge> [storage]
set -euo pipefail
CTID="${1:?ctid}"; BRIDGE="${2:-vmbr0}"; STORAGE="${3:-local-lvm}"
TEMPLATE="$(pveam available --section system | awk '/debian-12-standard/ {print $2}' | tail -1)"
pveam download local "$TEMPLATE" >/dev/null 2>&1 || true
pct create "$CTID" "local:vztmpl/$TEMPLATE" --hostname "logged-collector-$CTID" --cores 2 --memory 1024 --swap 512 \
  --rootfs "$STORAGE:16" --net0 "name=eth0,bridge=$BRIDGE,ip=dhcp" --unprivileged 1 --features nesting=1 --onboot 1
pct start "$CTID"; sleep 5
pct exec "$CTID" -- bash -c "apt-get update -qq && apt-get install -y -qq curl ca-certificates >/dev/null"
pct push "$CTID" "$(dirname "$0")/install-collector.sh" /root/install-collector.sh
pct push "$CTID" "$(dirname "$0")/logged-collector.service" /root/logged-collector.service
pct exec "$CTID" -- env LOGGED_URL="$LOGGED_URL" LOGGED_TOKEN="$LOGGED_TOKEN" bash /root/install-collector.sh
echo "Point device syslog (UDP/TCP 514) and NetFlow (UDP 2055) at the container's IP:"
pct exec "$CTID" -- hostname -I
