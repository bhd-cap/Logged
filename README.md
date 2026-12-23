# Logged

Logged is BlackHawk Data's multi-tenant log platform for the MSSP practice. It collects firewall, network, identity, endpoint and email security logs from every client and stores them for at least 12 months. It turns raw events into detections and correlated incidents, and presents the result to analysts and to each client.

It has three parts:

| Part | Runs where | What it does |
|---|---|---|
| **Collector** (`logged-collector`) | At the client site, in Docker or a Proxmox LXC | Receives syslog (UDP/TCP/TLS), NetFlow/IPFIX, HTTP and log files from local devices. Labels and filters them, buffers to disk when the WAN is down, and forwards compressed batches to the cloud. Scans the local network for vulnerabilities on a schedule. Checks Active Directory passwords for sign-in and syncs the directory. Reports its health to Zabbix. |
| **Server** (`logged-server`) | In the cloud, one per MSSP | Parses and normalises events from 20+ formats. Pulls from vendor APIs (SentinelOne, CrowdStrike, Huntress, NinjaOne, Check Point Harmony, Entra ID / Defender, Okta, Duo, Google Workspace, Cloudflare, Zabbix) and public threat-intel feeds. Runs detection rules and network analytics, correlates alerts into incidents, and stores everything per client with its own retention. |
| **Dashboard** | Built into the server | Fleet watch board across clients, incidents, alerts, log search, network (NDR), identity, vulnerabilities, detection rules, data sources and settings. Staff and client users sign in with Entra ID, on-premises Active Directory (through the collector), Google Workspace, Okta or another OpenID Connect provider, or with an invited Logged account and an authenticator app. |

It also exposes a REST API for XDR, SOAR and cloud platforms, and a summary API for the **BlackHawk OneVision** client portal. An optional AI assistant (Claude, OpenRouter or a local model) writes incident summaries and turns plain-English questions into searches.

```
 client site                                      cloud (per MSSP)
┌──────────────────────────┐   HTTPS batches   ┌──────────────────────────────────────────┐
│ firewalls, switches,     │ ───────────────▶  │ logged-server                            │
│ servers, Zeek/Suricata   │   (gzip NDJSON,   │  parse → enrich → detect → correlate     │
│        │ syslog/NetFlow  │    disk spool)    │   │                │            │        │
│        ▼                 │                   │   ▼                ▼            ▼        │
│ logged-collector ────────┘                   │ ClickHouse      Postgres      Teams /    │
│  (Docker or LXC)         │                   │ (events, TTL    (incidents,   Slack /    │
└──────────────────────────┘                   │  per client)     rules, RLS)  webhooks   │
 SentinelOne · CrowdStrike · Huntress ·        │                                          │
 NinjaOne · Harmony · Entra/Defender · Okta  ─▶│ API connectors · threat-intel feeds      │
 Duo · Google · Cloudflare · Zabbix            │ dashboard · REST API · OneVision API     │
                                               └──────────────────────────────────────────┘
```

## Try it in two minutes

The demo runs everything in memory with three fictional clients and live synthetic traffic. Attack stories in the traffic produce real detections and incidents.

```bash
make demo            # needs Go 1.26 and Node 22; or:
docker build -t logged-server . && docker run --rm -p 8080:8080 logged-server --demo
```

Open http://localhost:8080 and pick a demo user. "Avery Stone" is the SOC lead and sees every client. The client users see only their own organisation.

## Deploy

- **Cloud:** `deploy/cloud/` contains a Docker Compose stack with the server, ClickHouse, Postgres, and Caddy for automatic HTTPS. See [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md).
- **Collector:** use `deploy/collector/` for Docker, or `deploy/lxc/` for a Proxmox LXC or any systemd host. See [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md#on-site-collector).
- **Sign-in:** set up Entra ID for staff and per-client access with [docs/ENTRA_SETUP.md](docs/ENTRA_SETUP.md). Invitations, the email gateway and local accounts with MFA are in [docs/USERS_AND_SIGNIN.md](docs/USERS_AND_SIGNIN.md).
- **Sources:** device and vendor setup is in [docs/INTEGRATIONS.md](docs/INTEGRATIONS.md). It covers Check Point, FortiGate, Palo Alto, Cisco ASA, SonicWall, Meraki, pfSense, Windows, Linux, NetFlow, Zeek/Suricata, SentinelOne, CrowdStrike, Huntress, NinjaOne, Harmony, Entra/Defender, Okta, Duo, Google Workspace, Cloudflare and Zabbix.
- **Monitoring:** the Zabbix templates for the collector and server are in `deploy/zabbix/`.

## Documentation

| | |
|---|---|
| [Architecture](docs/ARCHITECTURE.md) | Data flow, storage, tenancy and security model |
| [Deployment](docs/DEPLOYMENT.md) | Cloud stack, datacenter behind Cloudflare Tunnel, collectors, retention, backups, scaling |
| [High availability](docs/HIGH_AVAILABILITY.md) | Plan: Proxmox HA vs. a warm standby site, with a recommendation |
| [Entra ID setup](docs/ENTRA_SETUP.md) | App registration, app roles, staff vs. client users |
| [Users and sign-in](docs/USERS_AND_SIGNIN.md) | Invitations, email gateway (SMTP or Microsoft 365), local accounts with MFA, Google / Okta / OIDC sign-in, Duo |
| [Integrations](docs/INTEGRATIONS.md) | Per-device and per-vendor setup, OneVision, XDR/SOAR |
| [Investigating](docs/INVESTIGATION.md) | Address details on incidents (owner, DNS names, threat intel, activity), client DNS servers, clickable maps |
| [Detections](docs/DETECTIONS.md) | Rule builder, rule format, analytics, writing and testing rules |
| [AI assistant](docs/AI.md) | Claude, OpenRouter or a local model for incident summaries and plain-English search |
| [Threat intel](docs/THREAT_INTEL.md) | Feed catalog, top threats, applying to all or chosen clients, automatic apply |
| [Scanning](docs/SCANNING.md) | Network vulnerability scanning: what it checks, safety limits, CVE matching, finding lifecycle |
| [API](docs/API.md) | Authentication, query language, endpoints (OpenAPI at `/api/v1/openapi.yaml`) |
| [Roadmap](docs/ROADMAP.md) | The path to an open-XDR platform |

## Develop

```bash
make test               # go vet + unit tests (in-memory stores)
make test-integration   # also runs the store suites against ClickHouse and Postgres
cd web && npm run dev   # dashboard with hot reload, proxied to a server on :18080
```

The code is organised as follows:

- `internal/parse`: device log parsers.
- `internal/netflow`: NetFlow/IPFIX decoding.
- `internal/detect`: rules and analytics. Built-in rules are YAML files in `internal/detect/rules/`.
- `internal/correlate`: incident correlation.
- `internal/connectors`: vendor API connectors.
- `internal/store`: event storage.
- `internal/meta`: metadata store with row-level security.
- `internal/server`: the HTTP API.
- `web/`: the dashboard.
