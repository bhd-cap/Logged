# Integrations

There are three ways in:

- **On-site devices** send syslog or NetFlow to the client's collector.
- **Cloud services** are pulled by connectors that run in the Logged server. Each connector has a checkpoint, so a restart never misses or duplicates events.
- **Anything else** can push JSON over HTTPS with an API key.

The format is detected automatically. If a device's format is ambiguous, add a hint for it in the collector's `sources` list (exact IP or CIDR):

```yaml
sources:
  - {match: 10.0.0.1, source_type: checkpoint, fields: {site: HQ}}
```

Parser hints: `checkpoint`, `fortinet`, `paloalto`, `cisco_asa`, `sonicwall`, `pfsense`. Use `fields` to label every event from that device; the labels are searchable as `attrs.site:HQ`.

## Firewalls and network devices (syslog to the collector)

| Device | Configure | Notes |
|---|---|---|
| **Check Point** (Quantum, Spark, Maestro) | Use **Log Exporter** on the management server or each log server: `cp_log_export add name logged target-server <collector IP> target-port 514 protocol tcp format syslog read-mode semi-unified`, then `cp_log_export restart name logged`. Spark/SMB: *Logs & Monitoring → Log Servers → syslog*. | The `syslog` (key=value) and `cef` formats are both parsed. Firewall, URL Filtering, Application Control, IPS, Anti-Bot, Threat Emulation and VPN blades map to network, web, IDS and VPN events. Anti-Bot and Threat Emulation detections have their own rules (`bh-cp-001/002`). |
| **FortiGate** | `config log syslogd setting` → `set status enable`, `set server <collector IP>`, `set mode reliable` (TCP 514), `set format default`. Enable traffic, UTM, event and VPN logs. | `set format cef` also works. |
| **Palo Alto** (PAN-OS) | Device → Server Profiles → Syslog (TCP 514, BSD format, default CSV payload). Add the profile to log forwarding for traffic, threat, URL, GlobalProtect and system logs. | |
| **Cisco ASA / FTD** | `logging enable`, `logging timestamp`, `logging host inside <collector IP>`, `logging trap informational`. For flows, use NSEL: `flow-export destination inside <collector IP> 2055`. | Message IDs 106xxx, 302xxx, 113xxx, 605xxx, 611xxx and 7xx (AnyConnect) map to traffic, auth and VPN events. |
| **SonicWall** | Log → Syslog: add a server on 514. Set *Syslog format* to *Default* (or *ArcSight* for CEF). | |
| **Meraki MX/MR/MS** | Network-wide → General → Reporting: add the collector as a syslog server with roles *Flows, URLs, Security events, Appliance event log*. Meraki NetFlow can go to 2055. | |
| **pfSense / OPNsense** | Status → System Logs → Settings → Remote logging to the collector, port 514. | `filterlog` is parsed. |
| **Switches, wireless, UPS, other** | Standard syslog to 514. | RFC 5424 and RFC 3164 headers are parsed. Other content is stored as `message` and is searchable. |
| **NetFlow / IPFIX** | Export v5, v9 or IPFIX to UDP 2055 on the collector. | Gives bytes and packets per connection where the firewall doesn't log them. Feeds the beaconing and exfiltration analytics. |

## Servers and endpoints

- **Windows.** Install Winlogbeat or NXLog and point the HTTP output at `http://<collector>:8088/` (JSON lines).
  - Collect *Security*, *System*, *Microsoft-Windows-Sysmon/Operational*, *PowerShell/Operational* and *Windows Defender/Operational*.
  - Domain controllers matter most: 4624/4625/4740/4720/4726/4728/4732/4756/4672/4688/1102/7045.
  - Sysmon with a community config (for example SwiftOnSecurity's) adds the process and network detail that the endpoint rules use.
- **Linux.** Configure rsyslog with `*.* @@<collector>:514` (TCP). `sshd`, `sudo`, `su`, account changes and cron are parsed.
- **DNS servers.** BIND query logs and dnsmasq logs over syslog. Zeek's `dns.log` is better if a sensor is deployed.

## NDR sensor (Zeek and Suricata)

Deploy the collector's `sensor` profile on a SPAN or TAP port ([DEPLOYMENT.md](DEPLOYMENT.md#ndr-sensor-optional)).

- **Zeek** produces connection, DNS, HTTP, TLS (SNI, JA3) and file records.
- **Suricata** produces IDS alerts.

Together they drive the network analytics: beaconing, DNS tunnelling, internal scanning, lateral movement over admin protocols, and the IDS rules. They also cover east-west traffic that the perimeter firewall never sees.

## Cloud connectors

Add connectors under **Data sources → Cloud connectors**. Credentials are encrypted at rest and are never returned by the API.

- **Single-client** connectors (Entra ID, Okta, Google Workspace, generic HTTP) are created for one client.
- **Provider-level** connectors (SentinelOne, CrowdStrike, Huntress, NinjaOne, Harmony, Duo, Cloudflare, Zabbix) use one MSP credential and map each vendor organisation, site, CID or account to a client. Organisations that are not yet mapped are listed on the connector so they can be assigned, and their events are held back rather than guessed. These can also be created for a single client with that client's own credential.

| Connector | Credentials | Collects | Interval |
|---|---|---|---|
| **SentinelOne** | Console URL plus a service user API token with the *Viewer* role. Use the MSP/account scope to cover all sites. | Threats, with mitigation status, classification, file hash, path and command line. Sites (or accounts) map to clients. | 2 min |
| **Huntress** | API key and secret (Account → API Credentials) | Incident reports, signals and agents, per organisation | 5 min |
| **NinjaOne** | Client-credentials API app with the *Monitoring* scope (Administration → Apps → API). Pick the instance region. | Activities and alerts (conditions, AV detections, patch failures), per organisation | 5 min |
| **Check Point Harmony Email & Collaboration** | Infinity Portal → Global Settings → API Keys → **Account API key for "Email & Collaboration"**. A *User* API key authenticates but every HEC call then returns HTTP 500. | Phishing, malware, DLP and anomaly events with sender and recipient, per scope. Spam and graymail are skipped unless *Include spam/graymail* is on. | 5 min |
| **Microsoft Entra ID & Defender** | The client's directory ID (after admin consent, see [ENTRA_SETUP.md](ENTRA_SETUP.md#5-collect-the-clients-entra-and-defender-logs)) | Sign-ins, directory audits, Defender XDR alerts, and every 6 hours the directory: users and admin roles ([USERS_AND_SIGNIN.md](USERS_AND_SIGNIN.md#identity-sources-directory-sync)) | 5 min |
| **Zabbix** | API URL plus an API token for a read-only user (Zabbix 5.4+) | Problems and recoveries. Mapped to clients by an event/host tag (default `client`) or by host group. | 2 min |
| **CrowdStrike Falcon** | API client (Support and resources → API clients and keys) with **Alerts: Read**, plus **Flight Control: Read** on a parent CID to name child CIDs. Pick the API URL for your cloud (US-1, US-2, EU-1, GovCloud). | Alerts API v2: endpoint, identity, cloud and OverWatch detections with host, user, command line, hash and ATT&CK technique. A parent CID's client covers every child; map each CID to a client. | 2 min |
| **Cloudflare** | API token with **Account › Account Settings: Read** (audit logs) and **Account › Access: Audit Logs: Read** (Zero Trust) on each client account | Account audit logs (configuration changes, API tokens, members) and Zero Trust Access sign-in requests. Each account maps to a client. For WAF, DNS and Gateway logs, set up Logpush to Logged's HTTP ingest. | 5 min |
| **Cisco Duo** | Admin API application (Applications → Protect an application → *Admin API*) with **Grant read log**: API hostname, integration key, secret key. An MSP parent's Accounts API credentials plus child account IDs read every client. | Authentication logs (push, passcode, phone; approvals, denials and fraud reports) and administrator actions such as bypass codes and policy changes | 5 min |
| **Google Workspace** | A Google Cloud service account with a JSON key and **domain-wide delegation** for `https://www.googleapis.com/auth/admin.reports.audit.readonly` (Admin console → Security → API controls), plus an admin to act as | Reports API: sign-ins (failures, suspicious logins, 2-Step Verification changes), admin console changes, SAML app sign-ins and OAuth grants. Looks back three hours each run for late-arriving data without duplicating. | 10 min |
| **Okta** | API token from a read-only administrator | System Log: sign-ins, MFA challenges and factor changes, lockouts, admin actions and ThreatInsight detections | 2 min |
| **Generic REST API** | URL with a `{since}` placeholder, items path, timestamp field, optional next-page path and auth header | Any JSON API that returns events, such as a cloud audit log | 5 min |

Vendor alerts (SentinelOne, CrowdStrike, Huntress, Defender, Harmony) become alerts in Logged directly (`bh-ven-001` and the vendor analytic). They are then correlated with network and identity activity on the same user, host or IP. For example, a Huntress detection on a laptop joins the same incident as that laptop's beaconing seen at the firewall.

## Zabbix

Logged works with Zabbix in both directions:

1. **Zabbix monitors Logged.** Import `deploy/zabbix/logged_templates.yaml` and link *Logged Collector by HTTP* to each collector host and *Logged Server by HTTP* to the cloud server ([DEPLOYMENT.md](DEPLOYMENT.md#monitoring-with-zabbix)).
2. **Zabbix problems flow into Logged.** Use either method:
   - **Pull.** Add the *Zabbix* connector. This is simplest when one Zabbix server covers many clients that are tagged by client.
   - **Push.** Import `deploy/zabbix/logged_mediatype.yaml` (*Alerts → Media types → Import*). In the media type, set `url` to your Logged address and `api_key` to an API key with the `ingest` scope. For each client, give a Zabbix user the *Logged* media with **Send to** set to the Logged client ID (for example `riverbend-health`), and add an action that sends to that user. Problems arrive within seconds, with severity, host, tags and recovery.

Monitoring events are stored with the client's logs, so an outage, a configuration change and a security alert on the same host appear together in search and on the entity page.

## Push from anything (API)

Create an API key with the `ingest` scope (**Settings → API keys**) and POST to:

```
POST /api/v1/tenants/{client}/ingest/events?format=json&source_type=myapp
Authorization: Bearer lgd_...
Content-Type: application/json            (gzip with Content-Encoding: gzip)

[{"timestamp":"2026-12-18T10:00:00Z","src_ip":"10.0.0.5","user":"alice","action":"login","outcome":"failure"}]
```

- `format=json`: arrays or NDJSON. Common field names (`src_ip`/`source.ip`, `user`/`user.name`, `@timestamp`, …) are mapped. Everything else lands in `attrs`.
- `format=raw`: one log line per line, parsed exactly as if it came from a collector.
- `format=event`: already-normalised events in Logged's schema (see `/api/v1/openapi.yaml`).
- Webhooks: `POST /api/v1/tenants/{client}/ingest/webhook/{source}`. These accept a vendor's native JSON webhook payload (Zabbix, or generic).

A single request is limited to 100,000 events. If the server is shedding load it answers `429`; retry with backoff.

## XDR, SOAR and cloud platforms (pull)

Read APIs, with keys scoped `read` (plus `write` to triage):

| Endpoint | Use |
|---|---|
| `POST /api/v1/tenants/{client}/search` | Run a query (same language as the dashboard), page through raw events |
| `GET /api/v1/tenants/{client}/alerts`, `…/incidents`, `…/incidents/{id}` | Detections and correlated incidents, with entities, tactics, timeline and evidence |
| `PATCH /api/v1/tenants/{client}/incidents/{id}` | Acknowledge, assign, resolve from a SOAR playbook |
| `GET /api/v1/tenants/{client}/entities/{type}/{value}` | Everything known about a user, host, IP, domain or hash |
| `POST /api/v1/intel` | Push indicators (IP, CIDR, domain, URL, hash) from a TIP; matches alert immediately |
| `POST /api/v1/tenants/{client}/vulnerabilities` | Push scanner findings (see Roadmap) |

For outbound delivery, use notifications (**Settings → Notifications**) with signed webhooks. These push alerts and incidents to a SOAR, ticketing system (Vivantio, ServiceNow, Jira) or chat as they happen. Each request carries `X-Logged-Timestamp: <unix seconds>` and `X-Logged-Signature: sha256=<hex>`, where the hex is HMAC-SHA256 of `<timestamp>.<body>` keyed with the channel secret. Reject requests with an old timestamp or a bad signature.

Use `client=all` with a provider key to query across every client.

## BlackHawk OneVision

OneVision shows each client a security operations view built from Logged, without the client needing a second login.

1. In Logged, create an API key with the **`onevision`** scope and no client restriction. This lets OneVision read every client's summary.
2. In OneVision, open **Super Admin → Integrations → Logged SIEM / NDR**. Add the Logged URL and the key; OneVision tests the key before saving it. Then pick each OneVision client's Logged client from the list.
3. OneVision clients with a mapping get a **SIEM & NDR** tab (all client roles; hideable per client like any other tab). It shows:
   - a posture grade;
   - open incidents by severity;
   - 7-day trends: events analysed per day by category, and new detections per day (critical & high vs. medium & lower);
   - top threats and ATT&CK tactics;
   - data-source health;
   - MTTA/MTTR;
   - links into Logged for users who also have Logged access.

The endpoints OneVision uses (`onevision` scope):

| Endpoint | Returns |
|---|---|
| `GET /api/v1/onevision/tenants` | Posture for every client: score, grade (green ≥ 85, yellow ≥ 70, red), open incidents by severity, alerts 24h/7d, events 24h, last event, collector status, connector errors, retention, MTTA/MTTR |
| `GET /api/v1/onevision/tenants/{client}/summary` | The above for one client, plus 7-day trends by category, new detections per day by severity, events by source, top threats, tactics and open incidents (title, summary, tactics, sources, deep link) |
| `GET /api/v1/onevision/tenants/{client}/incidents` | Open incidents (no evidence or comments) |

To embed Logged pages inside OneVision instead of only showing the summary, set `LOGGED_FRAME_ANCESTORS=https://onevision.example.com` on the Logged server.
