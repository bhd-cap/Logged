# Detections

Every event passes through the detection engine as it arrives. Two kinds of logic run:

- **Rules.** YAML in a Sigma-compatible dialect. About 36 ship built in (`internal/detect/rules/`). More can be added in the dashboard (**Detections → New rule**), through the API, or from files with `LOGGED_RULES_DIR`.
- **Analytics.** Stateful network and identity models that don't fit a rule (below).

Rules and analytics produce **alerts**. The correlator groups related alerts into **incidents** ([ARCHITECTURE.md](ARCHITECTURE.md#data-flow)).

## Rule format

```yaml
id: bh-auth-002                       # unique; built-ins use bh-*
name: Password spray
title: "Password spray from {{src_ip}} against {{count}} accounts"   # {{field}} and {{count}} are filled in
description: One source failed authentication against many different accounts.
severity: high                        # info | low | medium | high | critical
tactics: [credential-access]          # MITRE ATT&CK tactics (kill-chain progress and scoring)
techniques: [T1110.003]
logsource: {category: authentication} # optional pre-filter: category, source_type, vendor, product
detection:                            # Sigma-style selections and condition
  selection:
    outcome: failure
  condition: selection
threshold: {group_by: [src_ip], distinct: user, count: 10, window: 15m}
entities: [src_ip]                    # what the alert is "about"; drives incident linking
dedup: 4h                             # same rule and same entities within 4h updates the existing alert
```

### Detection syntax

Field names are Logged's schema fields: `src_ip`, `dst_ip`, `dst_port`, `user`, `host`, `action`, `outcome`, `process`, `command_line`, `domain`, `url`, `file_hash`, `signature`, `bytes_out`, and so on. Anything vendor-specific is under `attrs.<name>`. The full list is in `/api/v1/openapi.yaml` and in Search's field sidebar.

Logged adds these to every event at ingest, so rules (and searches and backtests) can use them:

| Field | Set when |
|---|---|
| `attrs.intel_threat` | An address, domain, URL or hash in the event is on a threat-intel list: the threat it belongs to (`Cobalt Strike`, `Emotet`, a phishing kit), or the indicator's description |
| `attrs.intel_source`, `attrs.intel_type`, `attrs.intel_value`, `attrs.intel_severity` | Same: the list, what matched (`ip`, `cidr`, `domain`, `url`, `hash`), the matched value and the indicator's severity (1–5). With several matches, the most severe is kept. |
| `attrs.cve` | The signature, vendor rule name or message names CVEs: their ids, comma-separated (`CVE-2021-44228,CVE-2021-45046`) |

Tags reflect the indicator lists at the time the event arrived; events stored before an indicator was added don't get it.

```yaml
detection:
  selection:
    action: [deny, drop]              # list = any of
    dst_port|gte: 1024
    dst_ip|cidr: [10.0.0.0/8, 192.168.0.0/16]
    command_line|contains|all: [vssadmin, delete, shadows]
    process|endswith: \powershell.exe
    user|re: '^svc[-_]'
    attrs.result_code: "500121"
    domain|exists: true
  filter_known:
    src_ip: 10.0.0.53
  condition: selection and not filter_known
```

| Modifier | Meaning |
|---|---|
| `contains`, `startswith`, `endswith` | Substring tests (case-insensitive) |
| `all` | Every listed value must match (default: any) |
| `re` | Regular expression (RE2) |
| `cidr` | IP in network(s) |
| `gt`, `gte`, `lt`, `lte` | Numeric comparison |
| `exists` | Field present (`true`) or absent (`false`) |

Conditions support `and`, `or`, `not`, parentheses, `1 of selection_*` and `all of them`.

### Rule types

- **match** (default). One event that matches makes an alert.
- **threshold.** `threshold: {group_by: [...], count: N, window: 5m}` fires when a group reaches N matching events within the window. Add `distinct: <field>` to count unique values instead. For example, one source failing against 10 different users is a spray.
- **sequence.** Ordered steps per key within a window. Example: 8 failures, then a success for the same user.

  ```yaml
  type: sequence
  sequence:
    by: [user]
    window: 20m
    steps:
      - {name: failures, count: 8, detection: {f: {outcome: failure}, condition: f}}
      - {name: success, detection: {s: {outcome: success}, condition: s}}
  ```

- **scheduled.** Runs a query (the search language) on an interval and alerts on rows that cross a threshold. Use it for long windows and aggregates.

  ```yaml
  type: scheduled
  scheduled:
    query: "direction:outbound | stats sum(bytes_out) as bytes by src_ip"
    field: bytes
    op: ">="
    threshold: 20000000000
    interval: 1h
    lookback: 24h
  ```

### Scope and tuning

- A rule with no `tenant_id` applies to every client. A client-specific rule is created with `tenant_id` set, or under that client in the dashboard.
- Any rule can be turned off for individual clients (**Detections → rule → Clients**), or for everyone. Built-in rules can be disabled but not deleted. Editing a built-in rule turns it into your own copy, which later upgrades leave alone.
- To tune noise, add a `filter_*` selection and `and not filter_*` to the condition. Then **backtest** before saving: **Detections → rule → Backtest** runs the rule's filter over stored events for a client and range, and shows what would have fired.
- For noise from a known-good system (a scanner, a backup server), use the allowlist below instead of editing rules.

### Allowlist (known-good addresses)

**Detections → Allowlist** holds addresses and ranges the SOC trusts: vulnerability scanners, backup and monitoring servers, pentest hosts during an engagement, partners' servers, or a CDN address wrongly listed by a threat feed. Logged doesn't raise its own detections for events from or to them.

Each entry has:

| Setting | Choices |
|---|---|
| Address or range | `10.0.9.5`, `10.0.9.0/24` or an IPv6 range. At most a /8 for IPv4 or a /32 for IPv6 |
| Client | One client, or every client. Entries for every client need staff with access to every client |
| Matches when the address is the | Source or destination (default), source only, or destination only |
| Suppresses | Every Logged detection, or only chosen ones: rules, *Threat intel matches*, beaconing, data-volume anomaly, impossible travel |
| Name and reason | Shown next to the address on incidents, so the next analyst knows why it's trusted |
| Expires | Never, or a date. Expired entries stop working and stay listed until removed |

What it does:

- An allowlisted event raises no alert for the rules the entry covers, and doesn't count towards their thresholds. With a scanner allowlisted for "Port scan", its probes don't add up to an alert even alongside other sources.
- **Alerts from security tools (SentinelOne, CrowdStrike, Huntress, Defender, Harmony) are never suppressed.** If the EDR on a trusted server raises an alert, you still see it. Use the vendor's own exclusions for those.
- Events are still stored and searchable; only detections are suppressed. Existing alerts and incidents aren't closed.
- **Suppressed** counts how many detections each entry stopped, and when it last did. An entry that never suppresses anything may be stale.
- Backtests leave out allowlisted events, as live detection does.
- On an incident, addresses on the allowlist are marked **Allowlisted**. If an allowlisted address is also on a threat-intel list, a warning asks you to check the entry is still right.
- Adding an entry is quickest from an incident: open the address under **Addresses in this incident** and click **Allowlist this address**.

Only staff who can edit detection rules can change the allowlist. Client users with access to detection settings can see their client's entries. Every change is in the audit log.

### The rule builder

**Detections → New rule** opens the builder, which writes the YAML for you:

1. Start from a common case or from scratch: *allowed connection to a known threat*, *exploit attempt for a CVE*, *brute force from one source*, *password spray*, *sign-in from a country*, *traffic with an address or network*, *large upload*, *suspicious command line*.
2. Pick the kind of events to check (sign-ins, network, IPS, endpoint…) and the clients it applies to.
3. Add conditions: a field (source IP, destination IP, port, user, host, threat-intel threat, CVE, signature, country, command line… or any `attrs.` field), a comparison (is, contains, starts or ends with, regex, is in network, greater or less than, has any value, is empty) and one or more values. Combine them with **all** or **any**, and exclude a condition with **Where not**.
4. Add exceptions for known-good sources, scanners or service accounts.
5. Choose **alert on every matching event**, or **alert when matches add up**: N events (or N different users, ports, addresses…) within a window, counted separately per source IP, user, host or any field.
6. Set the severity, ATT&CK tactics and techniques, what the alert is about (it links alerts into incidents), the title, and how long repeats update the same alert.
7. **Validate**, then **Test against last 7 days**, then **Create rule**.

**Generated YAML** shows the rule as it will be saved. Switch to **YAML** to fine-tune it by hand (those edits aren't copied back to the builder). Built-in and existing rules open in the YAML editor.

**Alert on this address**, on an incident's address details, opens the builder with that address filled in.

### Writing a rule by hand

1. Find the events in **Search**: `source_type:windows signature:4625 | stats count() by user, src_ip`.
2. In **Detections → New rule → YAML**, start from the template, paste the selection, and click **Validate**. Validation compiles the rule and reports the exact field or syntax error.
3. Backtest it against one client over 7 or 30 days.
4. Save it. It is live on the next event; there is no restart.

The API equivalents:

- `POST /api/v1/rules/validate` `{source}`
- `POST /api/v1/tenants/{client}/rules/{id}/backtest?range=7d` (with an optional body `{source}` to test an unsaved draft)
- `POST /api/v1/rules` `{source, tenant_id?, enabled?}`

## Built-in analytics

| Analytic | What it finds | Defaults |
|---|---|---|
| **Beaconing** | Internal host → external IP:port with very regular intervals (C2 check-ins) | ≥ 12 connections, coefficient of variation ≤ 0.15, gaps between 10 s and 2 h. DNS, NTP, DHCP, NetBIOS, SNMP, syslog and mDNS ports are ignored. |
| **Exfiltration** | A host's outbound bytes this hour far above its own baseline | ≥ 1 GiB and ≥ 10× the EWMA hourly baseline |
| **Impossible travel** | Same user signs in from two places that are too far apart for the time between them | > 900 km/h (needs GeoIP) |
| **Threat intel** | Any event with an IP, CIDR, domain, URL or hash on an indicator list | Indicators are added in **Settings → Threat intel** or with `POST /api/v1/intel` |
| **Vendor alerts** | SentinelOne, Huntress, Defender and Harmony detections become Logged alerts, so they correlate with everything else | Severity ≥ low |
| **DNS features** | Each DNS event gets label entropy, longest label and base domain (`attrs.dns_entropy`, …), which the DNS tunnelling rule uses | |

## How severity becomes an incident

- High and critical alerts open an incident on their own.
- Medium alerts open one when a second, independent signal involves the same entity.
- Later alerts on the same user, host, external IP, domain or hash join the open incident. Each join adds to its score:
  - more ATT&CK tactics;
  - more independent sources (firewall plus EDR plus identity counts more than three firewall alerts);
  - further progress along the kill chain.
- Analysts see this in the incident's **story** view: kill-chain progression, every alert in time order, entities, and which sources saw it.

### Score and severity

| Part | Points |
|---|---|
| Highest alert severity | info 10, low 25, medium 45, high 65, critical 85 |
| ATT&CK tactics beyond the first | +5 each, up to +15 |
| Independent sources beyond the first | +4 each, up to +10 |
| Alerts beyond the second | +1 each, up to +5 |
| First and last tactic at least four kill-chain stages apart | +5 |
| Host risk (below) | up to +20 |
| A privileged directory account is involved (below) | +10 |

The score is capped at 100. An incident's severity is the highest its alerts reported, raised to high at a score of 65 and to critical at 85. If the risk goes away (a vulnerability is fixed), the severity comes back down. When an analyst sets the severity by hand, scoring never changes it again.

### Host risk

Every IP address and host in an incident is looked up in the client's findings. That covers the [network scanner](SCANNING.md) and imported scanners, and includes open and accepted findings but not fixed ones. Host names are matched case-insensitively, by full or short name.

| What the host has | Points |
|---|---|
| A CVE that the incident's own alerts name (for example, an IDS signature for CVE-2021-44228 against a host with CVE-2021-44228 open) | 20: the attack aims at a weakness the host has |
| A known-exploited (CISA KEV) CVE | 15 |
| A critical finding | 6 |
| A high finding | 3 |
| A management or database service exposed to the internet | 4 |

These add up to 20 per host and 20 per incident.

- The incident shows a **Vulnerable hosts** panel listing the hosts, their known-exploited CVEs and counts, with links to their findings. Its summary names the worst host, and the timeline records each change in host risk.
- Open incidents are re-scored whenever a scan finishes, findings are imported, or a finding is accepted, fixed or reopened. An incident can therefore move up the queue after the fact, when a scan discovers that the host under attack is vulnerable.
- Accepted risks still count: an attack on a host with an accepted known-exploited CVE is exactly when that acceptance needs revisiting. The panel shows how many of the findings were accepted.
- The fleet **Incident queue** and the Incidents page list incidents highest score first. The Incidents page can switch to most recent.

### Privileged accounts

Logged keeps each client's directory accounts in sync: Entra ID users with their admin roles, and Active Directory users with their admin-group membership (nested groups included). See [USERS_AND_SIGNIN.md](USERS_AND_SIGNIN.md#identity-sources-directory-sync).

When an incident involves a user who is privileged, it scores +10 and the account is listed on the incident, and in its summary, with what makes it privileged. The user can be written as `jdoe`, `CORP\jdoe` or `jdoe@corp.example.com`.

- **Entra ID admin roles:** Global, Privileged Role, Privileged Authentication, Security, Exchange, SharePoint, User, Authentication, Application, Cloud Application, Conditional Access, Intune, Hybrid Identity, Helpdesk, Teams and Compliance Administrator.
- **AD groups:** Domain Admins, Enterprise Admins, Schema Admins, Administrators, Account Operators, Backup Operators, Server Operators, Print Operators, DnsAdmins, Group Policy Creator Owners, Key Admins and Enterprise Key Admins.

Accounts that are disabled in the directory but active in the logs, or unused for 90 days, are flagged. Each directory sync re-scores open incidents.

