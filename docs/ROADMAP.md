# Roadmap

The goal is to consolidate the stack into one platform with the coverage of an "open XDR" product such as Stellar Cyber, while keeping it simple to run, integrate and change. The platform covers SIEM, NDR, correlation, identity analytics and vulnerability context, and runs alongside the EDR, MDR and RMM tools that are already in place.

## Where things stand

| Capability | Status |
|---|---|
| Multi-tenant log platform, 12+ month per-client retention, S3 archive | Done |
| On-site collector (Docker, LXC), store-and-forward, remote config | Done |
| Firewall, network, Windows, Linux, DNS, NetFlow/IPFIX parsing | Done |
| NDR: Zeek/Suricata sensor, beaconing, exfiltration, DNS tunnelling, scanning, lateral movement | Done |
| Identity: Entra sign-ins and audits, brute force, spray, MFA fatigue, impossible travel, privilege changes | Done |
| Correlation into incidents with kill-chain scoring | Done |
| Connectors: SentinelOne, Huntress, NinjaOne, Harmony Email, Entra/Defender, Zabbix, generic REST | Done |
| Entra sign-in for staff and clients, RBAC, API keys, audit log | Done |
| OneVision summary API and the SIEM & NDR tab in OneVision | Done |
| Vulnerability findings: data model, import API, shown alongside hosts and incidents | Done |

## Next

1. **Vulnerability scanning.**
   - Add a `scanner` module to the collector that runs scheduled discovery and vulnerability scans of the local network. It would wrap an open engine (Nuclei templates for services and web, plus a CVE-matched service and version inventory) so that nothing leaves the site except findings.
   - Findings already have a home: `POST /tenants/{c}/vulnerabilities`, the Vulnerabilities page, and entity pages. The scanner would also feed host risk into incident scoring: an alert on a host with a known exploited vulnerability ranks higher.
   - Import adapters for NinjaOne patch data, Defender Vulnerability Management (Graph) and Tenable/Qualys exports would cover hosts the scanner can't reach.
2. **Response actions (SOAR-lite).** One-click and playbook actions from an incident:
   - isolate the host (SentinelOne, Huntress, Defender);
   - disable the user and revoke sessions (Entra);
   - block an IP or domain (Check Point, FortiGate and Palo Alto APIs);
   - quarantine mail (Harmony).

   Each action needs analyst approval and is written to the audit log.
3. **Case management and ticketing.** Two-way sync of incidents with the service desk (Vivantio, the same instance OneVision uses), SLA timers per client, and a monthly client report (PDF) from the OneVision summary data.
4. **More sources.**
   - AWS CloudTrail/GuardDuty, Azure Activity, GCP audit (through the generic connector today; first-class parsers next);
   - Okta and Google Workspace;
   - Duo, Cisco Umbrella, Zscaler;
   - Microsoft 365 unified audit log;
   - Cloudflare Zero Trust.
5. **UEBA baselines.** Per-user and per-host behaviour baselines (sign-in times, countries, peer group, data volume) with anomaly scoring, extending the exfiltration baseline that already exists to identity and endpoint activity.
6. **Detection content.**
   - Import community Sigma rules with a field-mapping profile and backtesting before enabling them.
   - Coverage reports per client against ATT&CK.
   - Tuning suggestions from alert dispositions (false-positive rate per rule per client).
7. **Scale-out.** Replicated ClickHouse (Keeper) with sharding by client, tenant-sticky ingest routing for multiple server replicas, and a Helm chart.

## Principles that stay fixed

- **One binary per role and plain configuration.** Collectors are zero-touch after the token. Detection rules are readable YAML that anyone on the team can change and backtest.
- **Client isolation is enforced by the database,** not only by application code. That means RLS in Postgres and a `tenant_id` predicate on every ClickHouse query.
- **Open formats in and out.** Syslog, CEF/LEEF, NetFlow, JSON, Sigma-style rules, OpenAPI, signed webhooks, S3 NDJSON archives. Data and content can always leave.
