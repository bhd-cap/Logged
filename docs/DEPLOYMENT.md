# Deployment

## Cloud server

`deploy/cloud/docker-compose.yml` runs the whole platform on one VM:

| Service | Role |
|---|---|
| `server` | `logged-server`: API, dashboard, ingest, detection, connectors |
| `clickhouse` | Event store with per-client retention |
| `postgres` | Metadata store with row-level security |
| `caddy` | HTTPS via Let's Encrypt, HTTP/3, compression |

### Sizing

| Total ingest across clients | VM | Disk for 13 months* |
|---|---|---|
| up to 500 events/s | 8 vCPU, 32 GB | 1–2 TB SSD |
| 500–3,000 events/s | 16 vCPU, 64 GB | 4–8 TB, or SSD plus object storage tiering |
| above 3,000 events/s | Split ClickHouse onto its own nodes (replicated), and run 2+ servers behind a load balancer | |

\*ClickHouse typically compresses firewall and syslog data 8–15×. A 500 events/s average at about 400 bytes per event is roughly 17 GB/day raw, or 1.5–2 GB/day on disk. Check real numbers under Settings → Usage once clients are live.

### Install

```bash
git clone https://github.com/bhd-cap/Logged && cd Logged/deploy/cloud
cp .env.example .env
# LOGGED_DOMAIN, plus random values for LOGGED_SECRET, CLICKHOUSE_PASSWORD, POSTGRES_PASSWORD:
#   openssl rand -hex 32
LOGGED_VERSION="$(git describe --tags --always --dirty)" docker compose up -d --build
docker compose logs -f server
```

`LOGGED_VERSION` becomes the version the server and its collector builds report (without it they report `dev`). Collectors compare versions exactly, so every build you deploy needs its own. Building on the headend produces **unsigned** collector builds, which collectors will not update themselves to; see [Collector updates](#collector-updates) for signed builds.

1. Point DNS for `LOGGED_DOMAIN` at the VM and open TCP 80 and 443 (UDP 443 is optional, for HTTP/3). Caddy obtains the certificate on first start.
2. Sign in with the break-glass admin from `.env`. Then set up Entra ID ([ENTRA_SETUP.md](ENTRA_SETUP.md)) and set `LOGGED_LOCAL_LOGIN=false`.
3. Create clients in **Settings → Clients**. Enter each client's retention, Entra directory ID (for client sign-in) and public IP ranges (for correct inbound/outbound direction).
4. Add a collector for each site (**Data sources → Collectors → Add collector**) and the vendor connectors (**Data sources → Cloud connectors**).

`LOGGED_SECRET` signs sessions **and** derives the key that encrypts connector credentials. Back it up with the database. If it changes, every saved connector secret has to be re-entered.

### Configuration reference

| Variable | Default | Purpose |
|---|---|---|
| `LOGGED_PUBLIC_URL` | `http://localhost:8080` | External URL. It sets the cookie security, the OIDC redirect and the links in notifications |
| `LOGGED_SECRET` | *(required)* | 32+ characters; see above |
| `LOGGED_CLICKHOUSE_URL` / `_DB` / `_USER` / `_PASSWORD` | | Event store; without a URL, events are kept in memory (demo only) |
| `LOGGED_CLICKHOUSE_STORAGE_POLICY`, `LOGGED_CLICKHOUSE_HOT_DAYS` | | Tiered storage (below) |
| `LOGGED_POSTGRES_DSN` | | Metadata store; without one, metadata is kept in memory (demo only) |
| `LOGGED_MIN_RETENTION_DAYS` | 365 | Lowest retention any client can be set to |
| `LOGGED_DEFAULT_RETENTION_DAYS` | 395 | Retention given to new clients |
| `LOGGED_MAX_RETENTION_DAYS` | 3650 | Upper bound |
| `LOGGED_ENTRA_*`, `LOGGED_GRAPH_*` | | See [ENTRA_SETUP.md](ENTRA_SETUP.md) |
| `LOGGED_LOCAL_LOGIN` | on if Entra is not set | Email, password and authenticator-code sign-in, for invited users without Microsoft accounts and break-glass admins ([USERS_AND_SIGNIN.md](USERS_AND_SIGNIN.md)) |
| `LOGGED_SMTP_HOST` / `_PORT` / `_SECURITY` / `_USERNAME` / `_PASSWORD` / `_FROM` / `_FROM_NAME` | | Email for invitations when it isn't set in Settings → Email |
| `LOGGED_AI_PROVIDER` / `_MODEL` / `_BASE_URL` / `_API_KEY` / `_EFFORT` | | AI assistant when it isn't set in Settings → AI ([AI.md](AI.md)) |
| `LOGGED_INTEL_FEEDS`, `LOGGED_ABUSECH_KEY`, `LOGGED_OTX_KEY` | | Threat-intel feeds to turn on at first start ([THREAT_INTEL.md](THREAT_INTEL.md#headless-setup)) |
| `LOGGED_BOOTSTRAP_ADMIN_EMAIL` / `_PASSWORD` | | Creates the first provider admin if no users exist |
| `LOGGED_TRUST_PROXY` | false | Trust `X-Forwarded-For` (set this behind Caddy or a load balancer) |
| `LOGGED_TLS_CERT` / `LOGGED_TLS_KEY` | | Serve HTTPS directly, without a proxy |
| `LOGGED_GEOIP_DB` | | Path to MaxMind GeoLite2/GeoIP2 City `.mmdb` (country, city, ASN on every IP) |
| `LOGGED_RULES_DIR` | | Extra YAML detection rules loaded at start |
| `LOGGED_ARCHIVE_S3_URL` / `_KEY` / `_SECRET` | | Daily per-client archive to S3-compatible storage |
| `LOGGED_METRICS_TOKEN` | | Bearer token required on `/metrics` |
| `LOGGED_FRAME_ANCESTORS` | | Origins allowed to embed the dashboard (e.g. the OneVision portal) |
| `LOGGED_DOWNLOADS_DIR` | `/usr/share/logged/downloads` | Collector binaries and installer served at `/downloads/` |
| `LOGGED_RELEASES_DIR` | `/var/lib/logged/releases` | Signed collector builds by version, for self-update (a volume in the compose file) |
| `LOGGED_CVE_LOOKUP` | on (off in demo) | Match scanner product versions to CVEs ([SCANNING.md](SCANNING.md)) |
| `LOGGED_CVEDB_URL` | `https://cvedb.shodan.io` | CVEDB-compatible API for those lookups |
| `LOGGED_DETECT_WORKERS` | CPUs ÷ 2 | Detection worker count |
| `LOGGED_LOG_LEVEL` | info | `debug` for troubleshooting |

### Retention and archive

- Each client has a `retention_days` value (Settings → Clients). It is stamped on every event at ingest and enforced by a ClickHouse TTL.
- If you raise or lower a client's retention, their existing data is re-stamped in the background, so it applies to the past as well.
- No client can go below `LOGGED_MIN_RETENTION_DAYS` (365 by default), which keeps the 12-month commitment.
- **Tiered storage.** Mount `deploy/clickhouse/storage-hot-cold.xml` (edit the bucket and credentials). Then set `LOGGED_CLICKHOUSE_STORAGE_POLICY=hot_cold` and `LOGGED_CLICKHOUSE_HOT_DAYS=30`. Data older than 30 days moves to object storage, and search still reaches it.
  - Set this **before** the first start: the storage policy is fixed when the table is created.
- **Archive.** With `LOGGED_ARCHIVE_S3_URL` set, the server writes each client's previous day to `…/<client>/<YYYY-MM-DD>.ndjson.gz` shortly after midnight UTC. Use bucket object lock or a lifecycle policy for immutable or longer-term retention.

### Backups

- **Postgres** holds clients, users, rules, incidents and audit records. It is small. Back it up nightly with `docker compose exec postgres pg_dump -U logged logged | gzip > logged-$(date +%F).sql.gz`, or use a managed Postgres instead.
- **ClickHouse** can be restored from the S3 archive. For faster recovery, use ClickHouse's `BACKUP DATABASE logged TO S3(...)` on a schedule.
- Keep `.env`, which contains `LOGGED_SECRET`, in your password vault.

### Upgrades

Run `git pull && LOGGED_VERSION="$(git describe --tags --always --dirty)" docker compose up -d --build`, or pull a CI image (tagged with the version and the commit; `latest` follows `main` and release tags). Schema changes are applied automatically at start and are additive. Collectors keep spooling while the server restarts. Upgrading the server does not change any collector: their versions are set separately ([Collector updates](#collector-updates)).

### Running on Kubernetes or managed databases

The server is a single stateless container that needs `LOGGED_*` environment and network access to ClickHouse and Postgres. ClickHouse Cloud and any managed Postgres 14+ work. Use `GET /healthz` for liveness and `GET /readyz` for readiness; readiness checks both stores.

## On-site collector

Create the collector first, in **Data sources → Collectors → Add collector**. Choose the client, then copy the `lgc_…` token, which is shown once. The dialog also shows ready-to-paste commands.

### Docker

```bash
mkdir logged && cd logged
curl -fsSLO https://raw.githubusercontent.com/bhd-cap/Logged/main/deploy/collector/docker-compose.yml   # or copy from the repo
curl -fsSLO https://raw.githubusercontent.com/bhd-cap/Logged/main/deploy/collector/collector.yaml
LOGGED_URL=https://logged.example.com LOGGED_TOKEN=lgc_... docker compose up -d
```

Or as a single command:

```bash
docker run -d --name logged-collector --restart unless-stopped --network host \
  -v logged-spool:/var/lib/logged -e LOGGED_URL=https://logged.example.com -e LOGGED_TOKEN=lgc_... \
  ghcr.io/bhd-cap/logged-collector:latest
```

Host networking is used so that the collector sees each device's real source IP and can bind UDP 514 and 2055.

### Proxmox LXC

Run this on the Proxmox host from a checkout of the repo:

```bash
LOGGED_URL=https://logged.example.com LOGGED_TOKEN=lgc_... ./deploy/lxc/proxmox-create-lxc.sh 210 vmbr0 local-lvm
```

This creates an unprivileged Debian 12 container (2 vCPU, 1 GB RAM, 16 GB disk) and installs the collector as a systemd service.

On an existing LXC or VM (Debian or Ubuntu), the server hosts the installer and binaries:

```bash
curl -fsSL https://logged.example.com/downloads/install-collector.sh | sudo LOGGED_URL=https://logged.example.com LOGGED_TOKEN=lgc_... bash
```

The installer downloads `logged-collector-linux-<arch>` from `https://<your server>/downloads/` and verifies its SHA-256. It installs it as `/var/lib/logged/bin/logged-collector` (linked from `/usr/local/bin/logged-collector`), writes `/etc/logged/collector.env` (mode 0640) and `/etc/logged/collector.yaml`, then enables and (re)starts the `logged-collector` service. For offline sites, use `LOGGED_BINARY=/path/to/logged-collector`.

The binary lives under `/var/lib/logged` because the service runs with `ProtectSystem=strict` and can only write there; that is what lets it update itself. Re-run the installer on collectors installed before self-update existed: it moves the binary and replaces the unit. Client sites only ever download from your Logged server, never from GitHub.

### Ports

| Port | Input |
|---|---|
| UDP/TCP 514 | Syslog (RFC 5424/3164, octet-counted or newline-framed) |
| TCP 6514 | Syslog over TLS (enable in `collector.yaml` with a certificate) |
| UDP 2055 | NetFlow v5/v9, IPFIX |
| TCP 8088 | HTTP JSON (Winlogbeat, NXLog, Fluent Bit) |
| TCP 9601 | Health: `/healthz`, `/status`, `/metrics` (Zabbix template) |

Outbound, the collector only needs HTTPS (443) to the cloud server. An HTTP proxy is supported with `cloud.proxy`.

### NDR sensor (optional)

Give the collector host a second NIC on a switch SPAN or TAP port. Then run:

```bash
SENSOR_IFACE=eth1 docker compose --profile sensor up -d
```

This starts Zeek (connections, DNS, HTTP, TLS, files) and Suricata (IDS) next to the collector. Uncomment the two `file` inputs in `collector.yaml` to forward their logs.

### Active Directory

For Active Directory sign-in and directory sync, the collector also needs:

- TCP 636 (LDAPS), or 389 with StartTLS, to the client's domain controllers;
- outbound HTTPS to Logged, which it already uses.

Nothing on the client's network is opened to the internet. See [USERS_AND_SIGNIN.md](USERS_AND_SIGNIN.md#active-directory-on-premises).

### Spool and outages

When the cloud is unreachable, batches are written to `spool.dir` (default `/var/lib/logged`, capped by `spool.max_bytes`, 20 GB by default). They are replayed in order when the connection returns. If the cap is reached, the oldest spool files are discarded first and counted as `dropped`, which the Zabbix template alerts on.

### Remote management

Inputs, per-device labels and drop filters can be edited for each collector in the dashboard. Changes reach the collector on its next heartbeat. The collector validates each new config before applying it and keeps running the previous one if validation fails.

## Collector updates

Collectors update themselves to a version you choose in the dashboard, from your Logged server only, and only to builds signed with BlackHawk's release key.

### Release key

The key is an ed25519 key pair. The private key signs collector builds and stays on the build machine or in CI secrets, never on the headend. The public key is compiled into the server and every collector.

```bash
go run ./cmd/logged-release keygen -out release.key     # prints the public key; store release.key in the vault
```

- In GitHub Actions, add the private key file's contents as the `LOGGED_RELEASE_KEY` secret. Add the public key as the `LOGGED_RELEASE_PUBKEY` repository variable (optional: it is derived from the secret if unset). CI then signs the collector builds in every server image it publishes for `main` and `v*` tags.
- To build by hand: `docker build --build-arg VERSION="$(git describe --tags --always)" --secret id=release_key,src=release.key -f Dockerfile .` The secret is never written to an image layer.
- To rotate the key, set `LOGGED_RELEASE_PUBKEY` to `old,new`, ship that build to every collector, then sign with the new key and drop the old one.

A collector built without a public key (`dev` builds) reports self-update as off. The installer's SHA-256 check is the trust step for the first install; every update after that must carry a valid signature. A `.sha256` from the same server is not accepted for updates, because whoever controls the server could change both.

### Builds on the headend

If you build the server on the headend (`docker compose up --build`), put `LOGGED_RELEASE_PUBKEY=<public key>` and `LOGGED_VERSION` in `deploy/cloud/.env` so that the server and its bundled collectors trust the key. The bundled builds are unsigned (the key isn't there to sign them), so upload signed builds as below.

The server image ships the collector builds it was built with: `/downloads/logged-collector-linux-<arch>` with a `.sha256` and, when signed, a `.sig`. At start the server copies signed builds into `LOGGED_RELEASES_DIR/<version>/`. That directory is a volume, so earlier versions stay available after the server is upgraded and you can roll collectors back to them.

To add a build without upgrading the server (a lab build, say), sign it on the build machine and upload it:

```bash
VERSION=$(git describe --tags --always)
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath \
  -ldflags "-s -w -X main.version=$VERSION -X github.com/bhd-cap/logged/internal/release.PublicKeys=$(go run ./cmd/logged-release pubkey -key release.key)" \
  -o logged-collector-linux-amd64 ./cmd/logged-collector
go run ./cmd/logged-release sign -key release.key -version "$VERSION" -arch amd64 logged-collector-linux-amd64
curl -fsS -H "Authorization: Bearer $LOGGED_API_KEY" -F binary=@logged-collector-linux-amd64 \
  -F signature=@logged-collector-linux-amd64.sig https://logged.example.com/api/v1/collector-releases
```

Uploads need a provider-wide API key with the `admin` scope (or a BlackHawk admin session). The server checks the signature against its own compiled-in key and refuses anything else.

### Rollout rings

Open **Data sources → Collectors → Collector versions** (BlackHawk staff only). Each ring has a target version, or *hold*, which pushes nothing. The defaults are `lab`, `pilot` and `all`. Each collector follows the first of these that is set:

1. the version pinned on the collector (**Updates** on its row),
2. the collector's ring,
3. the version pinned for its client,
4. the client's ring,
5. the `all` ring.

A typical rollout puts the lab client in `lab` and a few friendly clients in `pilot`, then moves the new version from `lab` to `pilot` to `all`. Every change is in the audit log, as is every update a collector completes, rolls back or refuses (shown as `collector:<name>`).

### What the collector does

On a heartbeat whose response names a different version, the collector:

1. downloads the `.sig`, checks it against its compiled-in key, then downloads the binary over its normal connection (`ca_file` and `proxy` apply) to `logged-collector.new` next to itself;
2. refuses it unless the signature verifies and names exactly this version, this architecture and the downloaded bytes' SHA-256, and unless `logged-collector.new -version` reports that version;
3. keeps the running binary as `logged-collector.prev`, writes a trial marker, swaps the new binary in with an atomic rename and exits (status 75) so systemd starts it.

The new version is on trial until it completes a heartbeat (default 5 minutes, `update.trial_period` in `collector.yaml`). If it cannot, or if it fails to start three times, it restores `.prev` and restarts. The old version then reports the rollback and does not try that version again until someone clicks **Retry** on the collector's **Updates** dialog. A headend outage during the trial also causes a rollback; retry once the headend is back. Download errors are retried with backoff (up to an hour).

The Version column on the Collectors tab shows each collector's version and update state: pending, updating, rolled back (with the reason), self-update off, or a target that has no build on the headend.

Self-update is off when:

- the collector runs in Docker. The image is the release there, so the collector reports "image update needed" and you update the image;
- it is not running under systemd. Set `LOGGED_SELF_UPDATE=on` if another supervisor restarts it when it exits;
- `update: {disabled: true}` is set in `collector.yaml`, or `LOGGED_SELF_UPDATE=off`, for a client that wants to control changes itself;
- the binary's directory is not writable (an install from before self-update: re-run the installer).

## Monitoring with Zabbix

Import `deploy/zabbix/logged_templates.yaml` (Zabbix 7.0+):

- **Logged Collector by HTTP.** Link it to each collector host. It alerts when the collector is down, when events are spooling or dropped, and when the cloud has been unreachable for 10 minutes.
- **Logged Server by HTTP.** Link it to a host for the cloud server. Set `{$LOGGED.URL}` and `{$LOGGED.METRICS.TOKEN}`. It covers readiness of both stores, ingest, store errors, backpressure and queue depth.

To send Zabbix problems *into* Logged so they sit alongside the security events, see [INTEGRATIONS.md](INTEGRATIONS.md#zabbix).
