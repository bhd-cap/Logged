# Architecture

## Data flow

```
collector ──HTTPS──▶ /api/v1/ingest/collector ─┐
devices  ──HTTP───▶ /api/v1/tenants/{t}/ingest ─┤
webhooks ─────────▶ …/ingest/webhook/{source} ──┤
vendor APIs ◀── connectors (scheduled pulls) ───┤
                                                ▼
                      parse ─▶ enrich ─▶ ┬─▶ writer ──────────▶ ClickHouse  (events, usage)
                                         ├─▶ detect (per-tenant workers) ─▶ alerts
                                         └─▶ correlate ─▶ incidents ─▶ notify (Teams/Slack/webhook)
                                                                   └──▶ Postgres (alerts, incidents, …)
```

1. **Collect.** The on-site collector stamps each raw line with the sending device IP and a parser hint. It drops anything matching local filters and batches the rest as gzip NDJSON. If the cloud is unreachable it spools to disk (default cap 20 GB) and retries in order. The collector's identity is a `lgc_…` token, which binds it to one client. It cannot send data for any other client.
2. **Parse.** `internal/parse` detects the format and normalises the event into one schema (`internal/schema`). Supported formats: RFC 5424/3164 syslog, CEF, LEEF, Check Point, FortiGate, Palo Alto CSV, Cisco ASA, SonicWall, Meraki, pfSense, Windows/Sysmon, Linux auth, BIND/dnsmasq, Zeek, Suricata EVE, NetFlow/IPFIX and generic JSON/KV. Common fields become typed columns: time, source/destination IP and port, user, host, action, outcome, bytes, URL, file hash, rule and signature. Everything else is kept in `attrs`, and the original line is kept in `raw`.
3. **Enrich.** Enrichment adds:
   - GeoIP country, city and ASN (MaxMind, optional);
   - traffic direction, based on private ranges plus each client's own public networks;
   - DNS features such as label entropy and base domain;
   - the client's retention period, stamped on each row.
4. **Store.** ClickHouse holds events (see *Storage*). The pipeline applies backpressure (HTTP 429) instead of growing memory without limit.
5. **Detect.** `internal/detect` evaluates every event against compiled rules. Rules are partitioned by tenant, so one client's state can never trigger an alert for another. It also runs streaming analytics: beaconing, exfiltration against an hourly baseline, impossible travel, threat-intel matches and vendor-alert passthrough. Scheduled rules run aggregate queries on an interval. See [DETECTIONS.md](DETECTIONS.md).
6. **Correlate.** `internal/correlate` deduplicates repeated alerts and links them into incidents through shared entities (user, host, public IP, domain, hash).
   - Private IPs only link alerts that have no stronger entity.
   - The client's own internet edge address and the observing firewall are never used as links, because they would glue unrelated activity together.
   - A high or critical alert opens an incident on its own. Medium alerts open one when they arrive from more than one signal.
   - The incident score combines severity, the number of ATT&CK tactics, the number of independent sources, how far along the kill chain the activity has progressed, and **host risk**: what is known to be vulnerable on the hosts involved (see [DETECTIONS.md](DETECTIONS.md#host-risk)).
7. **Notify.** Notifications go to Microsoft Teams (Adaptive Cards), Slack, or signed webhooks (`X-Logged-Signature: sha256=HMAC(timestamp.body)`). Each channel can filter by severity and client.

## Storage

**ClickHouse: events.** There is one `events` table for all clients.

- Partitioned by month and ordered by `(tenant_id, hour, source_type, ts)`, so every query is scoped to a client and time range first.
- Bloom-filter indexes on IPs, user, host, domain, hash and message tokens make needle searches fast across a year of data.
- **Retention is per row.** `TTL toDateTime(ts) + toIntervalDay(retention_days)`. Each client's retention is stamped at ingest, so clients with different contracts share one table. Changing a client's retention re-stamps their existing rows.
- The default is 395 days (13 months), the floor is 365 days, and it can be configured.
- Optional tiered storage moves data to object storage after `LOGGED_CLICKHOUSE_HOT_DAYS`.
- An optional daily archive writes each client's previous day to S3 as gzip NDJSON, for retention beyond the live window or for legal hold.
- `usage_daily` is a materialized view of events and bytes per client, source and day. It feeds billing and capacity reports.

**Postgres: everything else.** This covers clients, users, API keys, collectors, connectors (credentials encrypted with AES-256-GCM using a key derived from `LOGGED_SECRET`), rules, alerts, incidents, intel, notifications, saved searches, vulnerabilities and the audit log.

- Each kind is a table with indexed columns plus a JSONB document.
- **Row-level security is enforced in the database.** Each request runs as the `logged_tenant` role with `logged.tenants` set to the clients the caller may see. The policy `tenant_id = ANY(...)` is index-friendly. A bug in a handler cannot read another client's rows.
- Provider-wide reads, such as staff on "All clients", use an explicit provider scope.

Both stores have in-memory implementations used by the demo and unit tests. They are held to the same conformance suites (`internal/store/store_test.go`, `internal/meta/meta_test.go`).

## Tenancy and access

- A **tenant** is one client organisation. The MSSP itself is the *provider*.
- **Staff** (provider users) have one of these roles: `mssp_admin`, `mssp_analyst` or `mssp_viewer`. They can work across every client or a subset of clients.
- **Client users** have one of these roles: `tenant_admin`, `tenant_analyst` or `tenant_viewer`. They can only ever see their own tenant. A client admin can manage their own users and keys but cannot change retention or detection content.
- **Sign-in** is through Entra ID (OIDC with PKCE).
  - Users from the provider directory are staff.
  - Users from a directory listed on a client are that client's users.
  - Roles come from Entra app roles.
  - Optional just-in-time provisioning is available per client.
  - A local break-glass admin can be enabled.
  - See [ENTRA_SETUP.md](ENTRA_SETUP.md).
- **API keys** (`lgd_…`) carry scopes: `read`, `write`, `ingest`, `onevision` and `admin`. A key is bound to one client or to the provider. Keys are stored as SHA-256 hashes, so a stolen database does not yield usable keys.
- **Sessions** are signed cookies (HttpOnly, SameSite=Lax, Secure behind HTTPS). Writes require the `X-Requested-With: logged` header as CSRF protection. Sign-in attempts are rate-limited. Every change is written to the audit log.

## Collector

The collector is a single static binary with no runtime dependencies. It runs the same way in Docker, an LXC, or directly on a VM.

- **Inputs:**
  - syslog over UDP, TCP or TLS, with RFC 6587 octet counting and newline framing;
  - NetFlow v5/v9 and IPFIX, including Cisco ASA NSEL and reverse IPFIX fields;
  - HTTP JSON for Winlogbeat, NXLog and Fluent Bit;
  - file tailing with rotation handling and a positions file. This is used for Zeek and Suricata on a SPAN port.
- **Managed config:** inputs, device labels and drop filters can be edited in the dashboard (Sources → Collectors). The collector picks up the change on its next heartbeat (about one minute) and persists it, so it survives a restart without the cloud.
- **Health endpoints:** `/healthz`, `/status` and `/metrics` on port 9601. The Zabbix template uses them.

## Scaling notes

- Measured on one core: parsing takes about 5.6 µs per event and detection about 11 µs per event. One server comfortably handles several thousand events per second. ClickHouse is the component to scale first.
- The server is stateless apart from in-memory detection windows. To run several replicas, either partition collectors by client or accept that short-window threshold rules are evaluated per replica. Sticky routing by tenant at the load balancer avoids the problem.
- Detection workers are set with `LOGGED_DETECT_WORKERS` (default: half the CPUs). Each tenant always lands on the same worker, so its rule state stays consistent.
