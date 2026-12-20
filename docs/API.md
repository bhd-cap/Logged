# API

The full OpenAPI description is served at `GET /api/v1/openapi.yaml`. This page covers authentication, conventions and the query language.

## Authentication

| Caller | How |
|---|---|
| Scripts, SOAR, XDR, OneVision | `Authorization: Bearer lgd_<id>_<secret>` (or `X-API-Key: …`). Create keys in **Settings → API keys**. A key is bound to one client, or to the provider (all clients), and carries scopes. |
| Collectors | `Authorization: Bearer lgc_…`, issued per collector. It can only ingest for its own client and read its own managed config. |
| Browser | Session cookie from Entra or local sign-in. Writes also need `X-Requested-With: logged`. |

| Scope | Grants |
|---|---|
| `read` | Dashboards, search, alerts, incidents, rules, sources, client list, usage |
| `write` | Triage (acknowledge/assign/resolve, comments), threat intel, vulnerabilities |
| `ingest` | Push events and webhooks |
| `onevision` | OneVision summary endpoints, plus dashboards, alerts and clients |
| `admin` | Rules, connectors, collectors, notifications, users (read), audit log. Provider admins only |

A key can never exceed the role of the person who created it. Keys can be given an expiry (`ttl_days`). The secret is shown once and stored as a SHA-256 hash.

## Conventions

- Client-scoped paths are `/api/v1/tenants/{client}/…`. Provider users and keys may use `all` for every client they can see. Client users and keys always get their own client, whatever is in the path.
- Times are RFC 3339 UTC. Ranges use `range` (a duration such as `15m`, `24h`, `7d`, `90d`) or `from` and `to`.
- Errors are `{"error": "message"}` with a meaningful status:
  - `400` invalid input;
  - `401` not signed in;
  - `403` not allowed;
  - `404` not found or not yours;
  - `413` too large;
  - `429` rate-limited or backpressure.

## Search and the query language

```
POST /api/v1/tenants/{client}/search
{"query": "action:deny dst_port:3389 | stats count() by src_ip | sort -count | limit 20", "range": "24h"}
```

| Syntax | Meaning |
|---|---|
| `field:value` | Equals (case-insensitive for text) |
| `src_ip:10.20.0.0/16` | IP in CIDR |
| `user:adm*`, `host:*-dc0?` | Wildcards |
| `url=~"\.php\?id="` | Regular expression |
| `bytes_out>1000000`, `dst_port>=1024` | Numeric comparison |
| `NOT action:allow`, `-action:allow` | Negation |
| `a AND b`, `a OR b`, `( … )` | Boolean logic (AND is implied between terms) |
| `mimikatz` or `"failed password"` | Free text over the message |
| `attrs.rule_name:"Block Tor"` | Vendor-specific field |

Pipes:

| Command | Example |
|---|---|
| `stats` | `stats count(), dc(user) as users, sum(bytes_out) as out by src_ip` (`count`, `dc`, `sum`, `avg`, `min`, `max`) |
| `top` / `rare` | `top 10 dst_ip` |
| `timechart` | `timechart span=1h count() by action` |
| `sort` | `sort -count` (descending) |
| `limit` | `limit 50` |
| `fields` | `fields ts, src_ip, dst_ip, action` |

The same language is used in the dashboard search bar, saved searches and scheduled rules. On ClickHouse it compiles to parameterised SQL. User input is never interpolated into the SQL text.

## Main endpoints

| Area | Endpoints |
|---|---|
| Session | `GET /me`, `GET /system` |
| Clients | `GET/POST /tenants`, `GET/PATCH/DELETE /tenants/{c}`, `PUT /tenants/{c}/retention` |
| Events | `POST /tenants/{c}/search`, `GET /tenants/{c}/events/{id}`, `GET /tenants/{c}/fields`, `GET /tenants/{c}/fields/{field}` (top values), `GET /tenants/{c}/entities/{kind}/{value}`, `GET/POST /tenants/{c}/saved-searches`, `DELETE …/saved-searches/{id}` |
| Dashboards | `GET /overview` (all clients), `GET /tenants/{c}/dashboard`, `…/ndr`, `…/identity`, `…/sources`, `…/mitre` |
| Alerts and incidents | `GET /tenants/{c}/alerts`, `GET/PATCH /tenants/{c}/alerts/{id}`, `GET /tenants/{c}/incidents`, `GET/PATCH /tenants/{c}/incidents/{id}`, `POST …/incidents/{id}/comments` |
| Detections | `GET/POST /rules`, `POST /rules/validate`, `GET/PUT/PATCH/DELETE /rules/{id}`, `POST /tenants/{c}/rules/{id}/backtest` |
| Collectors | `GET /collectors`, `GET/POST /tenants/{c}/collectors`, `PATCH/DELETE …/collectors/{id}`, `POST …/collectors/{id}/rotate` |
| Collector updates (provider) | `GET/PUT /collector-updates` (rings), `PUT /tenants/{c}/collector-update` (client ring/pin), `PATCH …/collectors/{id}` `{"update_ring", "update_version", "update_retry"}`, `POST /collector-releases` (signed build upload); see [DEPLOYMENT.md](DEPLOYMENT.md#collector-updates) |
| Connectors | `GET /connector-types`, `GET/POST /connectors`, `PATCH/DELETE /connectors/{id}`, `POST /connectors/{id}/run` |
| Ingest | `POST /tenants/{c}/ingest/events?format=json\|raw\|event`, `POST /tenants/{c}/ingest/webhook/{source}` |
| AI assistant | `POST /tenants/{c}/incidents/{id}/ai-summary`, `POST /tenants/{c}/ai/query`, settings ([AI.md](AI.md#for-developers)) |
| Threat intel | `GET/POST /intel`, `DELETE /intel/{id}`, feeds, top threats and apply/withdraw ([THREAT_INTEL.md](THREAT_INTEL.md#api)) |
| Vulnerabilities | `GET/POST /tenants/{c}/vulnerabilities`, `PATCH /tenants/{c}/vulnerabilities/{id}` |
| Scanning | `GET /tenants/{c}/scans`, `GET /tenants/{c}/assets`, `POST /tenants/{c}/collectors/{id}/scan`, settings via `PATCH /tenants/{c}/collectors/{id}` `{"scan": …}` ([SCANNING.md](SCANNING.md)) |
| Admin | `GET/POST /users`, `PATCH/DELETE /users/{id}`, `POST /users/{id}/invite`, `GET/PUT /settings/email`, `POST /settings/email/test` ([USERS_AND_SIGNIN.md](USERS_AND_SIGNIN.md#api)), `GET/POST /api-keys`, `DELETE /api-keys/{id}`, `GET/POST /notifications`, `DELETE /notifications/{id}`, `POST /notifications/{id}/test`, `GET /audit`, `GET /usage` |
| OneVision | `GET /onevision/tenants`, `GET /onevision/tenants/{c}/summary`, `GET /onevision/tenants/{c}/incidents` |
| Health | `GET /healthz`, `GET /readyz`, `GET /metrics` (Prometheus text, optional bearer token) |

All paths above are under `/api/v1` except the health endpoints.
