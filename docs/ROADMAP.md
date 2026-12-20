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
| Connectors: SentinelOne, CrowdStrike, Huntress, NinjaOne, Harmony Email, Entra/Defender, Okta, Duo, Google Workspace, Cloudflare, Zabbix, generic REST | Done |
| Entra sign-in for staff and clients, RBAC, API keys, audit log | Done |
| Email invitations (SMTP or Microsoft 365 Graph), local accounts with authenticator-app MFA ([USERS_AND_SIGNIN.md](USERS_AND_SIGNIN.md)) | Done |
| Sign-in with Google Workspace, Okta and any OpenID Connect provider, per organisation, with email-first discovery and group-to-role mapping | Done |
| Entra ID sign-in configured from the dashboard; on-premises Active Directory sign-in through the collector, with an authenticator code | Done |
| Directory sync from Entra ID and Active Directory; privileged accounts raise incident scores | Done |
| AI assistant (Claude, OpenRouter or local models): incident summaries and plain-English search ([AI.md](AI.md)) | Done |
| Threat-intel feeds with a top-threats review, apply to all or chosen clients, automatic apply per feed or per threat ([THREAT_INTEL.md](THREAT_INTEL.md)) | Done |
| OneVision summary API and the SIEM & NDR tab in OneVision | Done |
| Vulnerability findings: data model, import API, shown alongside hosts and incidents | Done |
| Host risk in incident scoring: vulnerable, known-exploited and directly targeted hosts raise an incident's priority, with the reason shown | Done |
| Network vulnerability scanning from the collector: discovery, service identification, safe checks, CVE matching (CVSS/EPSS/KEV), asset inventory, finding lifecycle, optional Nuclei ([SCANNING.md](SCANNING.md)) | Done |

## Next

1. **Vulnerability scanning, next steps.**
   - Authenticated checks: Windows patch level over WinRM, Linux package versions over SSH. Distribution-aware version matching removes most backport false positives.
   - SMB checks (SMBv1, signing not required) and more service fingerprints, such as Fortinet, SonicWall, VMware ESXi and printers.
   - Import adapters for NinjaOne patch data, Defender Vulnerability Management (Graph) and Tenable/Qualys exports, for hosts the scanner can't reach.
   - Show scan coverage and open KEV counts in the OneVision SIEM & NDR tab.
2. **Response actions (SOAR-lite).** One-click and playbook actions from an incident:
   - isolate the host (SentinelOne, Huntress, Defender);
   - disable the user and revoke sessions (Entra);
   - block an IP or domain (Check Point, FortiGate and Palo Alto APIs);
   - quarantine mail (Harmony).

   Each action needs analyst approval and is written to the audit log.
3. **Case management and ticketing.** Two-way sync of incidents with the service desk (Vivantio, the same instance OneVision uses), SLA timers per client, and a monthly client report (PDF) from the OneVision summary data.
4. **More sources and sign-in options.**
   - SAML 2.0 sign-in, for providers without OpenID Connect.
   - AWS CloudTrail/GuardDuty, Azure Activity, GCP audit (through the generic connector today; first-class parsers next);
   - Cisco Umbrella, Zscaler, Cloudflare Gateway and WAF through the API (Logpush works today);
   - Microsoft 365 unified audit log;
   - MISP and STIX/TAXII threat-intel feeds, and sharing BlackHawk's own indicators across clients.
5. **More from the assistant.** Draft client-facing incident reports for OneVision, explain a detection rule or suggest tuning from its false positives, and triage new alerts into a suggested disposition for an analyst to confirm. Each one stays read-only until a person approves.
6. **UEBA baselines.** Per-user and per-host behaviour baselines (sign-in times, countries, peer group, data volume) with anomaly scoring, extending the exfiltration baseline that already exists to identity and endpoint activity.
7. **Detection content.**
   - Import community Sigma rules with a field-mapping profile and backtesting before enabling them.
   - Coverage reports per client against ATT&CK.
   - Tuning suggestions from alert dispositions (false-positive rate per rule per client).
8. **Scale-out.** Replicated ClickHouse (Keeper) with sharding by client, tenant-sticky ingest routing for multiple server replicas, and a Helm chart.

## Principles that stay fixed

- **One binary per role and plain configuration.** Collectors are zero-touch after the token. Detection rules are readable YAML that anyone on the team can change and backtest.
- **Client isolation is enforced by the database,** not only by application code. That means RLS in Postgres and a `tenant_id` predicate on every ClickHouse query.
- **Open formats in and out.** Syslog, CEF/LEEF, NetFlow, JSON, Sigma-style rules, OpenAPI, signed webhooks, S3 NDJSON archives. Data and content can always leave.
