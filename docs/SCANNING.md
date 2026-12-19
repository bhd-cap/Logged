# Network vulnerability scanning

Each on-site collector can scan its client's network on a schedule. It finds the hosts that answer, identifies the software behind every open port, and runs a set of read-only checks. It then sends the results to the cloud. The cloud matches exact software versions to known CVEs, keeps an asset inventory, and tracks every finding from first seen to fixed.

Scanning needs no extra software on the collector. [Nuclei](https://github.com/projectdiscovery/nuclei) can optionally be added for web application checks.

## What a scan does

1. **Discovery.** The collector tries TCP connections to a few common ports on every target address. A host is "up" if any port accepts or actively refuses the connection.
   - ICMP is not used: the collector runs without raw-socket privileges.
   - For small jobs (16 addresses or fewer, or 16 ports or fewer), discovery is skipped and the port scan itself finds the hosts.
2. **Port scan.** Every live host is checked against the port list:
   - *Common*: about 85 ports that matter for exposure and patching.
   - *Extended*: about 260 ports.
   - Or a custom list.
   
   Connections are rate-limited (default 100 per second) and spread across hosts, so no single device sees a burst.
3. **Identification.** For each open port, the collector reads what the service volunteers or asks one read-only question:
   - SSH, FTP, SMTP, POP3, IMAP, VNC and MySQL greetings;
   - an HTTP `GET /` (Server, X-Powered-By, page title);
   - the TLS handshake (certificate, expiry, self-signed, key size, and whether TLS 1.0/1.1 are still accepted);
   - Redis `INFO`, Memcached `version`, Elasticsearch `/`, Docker `/version`;
   - SNMP `sysDescr` (UDP 161).
   
   Products are recognised from about 20 fingerprints (OpenSSH, Apache, nginx, IIS, OpenSSL, PHP, Tomcat/Jetty, vsftpd, ProFTPD, Exim, MySQL/MariaDB, Redis, Cisco IOS/IOS XE, MikroTik RouterOS and others). A CPE name is produced **only when the exact version is known**.
4. **Checks.** These are confirmed by what the service actually did:

| Check | Severity |
|---|---|
| Redis accepts commands without a password | Critical |
| Docker Engine API open without TLS client authentication | Critical |
| VNC offers the "None" security type | Critical |
| SNMP answers to "private" | Critical |
| SNMP answers to "public" | High (critical from the internet) |
| Elasticsearch readable without authentication | High |
| Memcached open without authentication | Medium |
| Anonymous FTP login allowed | Medium |
| Telnet enabled | Medium |
| TLS certificate expired, or expiring within 14 days | Medium, low |
| TLS 1.0 / 1.1 still accepted, or an RSA key under 2048 bits | Medium |
| Self-signed certificate on an internet-facing service | Medium |
| RDP, SMB, databases, WinRM, VNC, Telnet, Docker API, kubelet, Memcached reachable from the internet (public targets only) | High or critical |

5. **Nuclei** (optional). If it is enabled and the `nuclei` binary is on the collector host, every discovered web service is passed to Nuclei. It runs with these settings:
   - Severity medium and above by default.
   - Templates tagged `dos`, `intrusive`, `fuzz`, `bruteforce` or `default-login` are always excluded.
   - Out-of-band interaction (interactsh) is off.
   - The template update check is off.

## What it never does

- **No exploits and no payloads.** Nothing is written to any device.
- **No password guessing.** The only "credentials" ever offered are the published defaults for read-only SNMP (`public`, `private`) and anonymous FTP. Turning off the SNMP check removes the SNMP probe entirely.
- **No internet scanning by accident.** Targets must be private ranges (RFC 1918, ULA, CGNAT, link-local). Public addresses are refused unless *Allow public addresses* is ticked, and only BlackHawk staff can tick it. Use it only for a client's own internet-facing IPs, with their written authorization.
- **No huge sweeps.** A scan refuses target sets larger than 4,096 addresses by default (`max_hosts`, up to 65,536).

## CVE matching

The cloud looks up each CPE in a CVEDB-compatible API. The default is [Shodan's CVEDB](https://cvedb.shodan.io): free, no API key, and it mirrors NVD with EPSS and CISA KEV flags added. Results are cached for 24 hours and requests are paced.

- Up to 50 CVEs per service are kept, known-exploited first, then by CVSS.
- **Severity** follows CVSS (9+ critical, 7+ high, 4+ medium). A known-exploited CVE is never below high.
- **Version matches are labelled "Version match".** Linux distributions often backport security fixes without changing the upstream version number. For example, Ubuntu's `OpenSSH 8.2p1` can be fully patched. The finding's guidance says to confirm against the vendor's package advisory. Findings the scanner observed directly are labelled "Confirmed by the scanner".
- Settings:
  - `LOGGED_CVEDB_URL` points the lookups at a mirror.
  - `LOGGED_CVE_LOOKUP=off` turns lookups off; findings from checks still work.
  - Demo mode uses built-in offline data.

## Findings raise incident priority

Findings feed incident scoring. An incident involving a host with a known-exploited CVE gains up to 20 points, as does one whose alerts target a CVE that is open on the host. Open incidents are re-scored whenever a scan finishes or a finding changes status, so a scan can move an existing incident up the queue. See [DETECTIONS.md](DETECTIONS.md#host-risk).

## Finding lifecycle

- **New.** A finding gets a stable identity from host, check (or CVE), port and protocol. The first scan that sees it creates it, and its *first seen* is that scan's time.
- **Fixed.** When a *complete* scan reaches a host and no longer sees a finding, the finding is marked fixed. Hosts that did not answer keep their findings, since an offline host isn't a fixed one. A scan that stopped early never closes anything.
- **Reopened.** If a fixed finding is seen again, it reopens and counts as new.
- **Accepted.** An analyst can accept a risk, which requires a note explaining why. Accepted findings stay accepted however often scans see them. Analysts can also mark a finding fixed or reopen it. Every change is in the audit log.
- **Events.** Every new or reopened finding is also written as an event (`source_type:logged_scanner`, `category:vulnerability`, `action:vulnerability-found`, with `attrs.cve`, `attrs.kev`). Findings can therefore be searched, alerted on with detection rules, and correlated with other activity on the same host. Each scan also writes one summary event (`action:scan-completed`).

## Setting it up

1. Open **Data sources → Collectors → (collector) → Scanning**:
   - **Targets**, one per line: `10.10.0.0/22`, `10.10.5.20-10.10.5.80`, `10.10.9.4`.
   - **Never scan**: medical devices, OT and PLCs, legacy printers, and anything the client asks to exclude.
   - **Ports**, **How often** (twice a day to weekly) and **Only between**, for example `01:00-05:00` in the collector's local time. This window applies to scheduled scans only.
   - **Connections per second**: 100 is gentle. Lower it for fragile sites.
2. **Save and push.** The collector picks the settings up on its next heartbeat (within 30 seconds) and persists them, so it keeps its schedule through restarts and cloud outages.
3. Use **Scan now** to run immediately, ignoring the window.
4. Results appear under **Vulnerabilities**:
   - *Findings*: filter by open, accepted, fixed or all; click a row for evidence, fix guidance and references.
   - *Assets*: every host that answered, with its services, software and open findings.
   - *Scans*: each run, with scope, duration, how many hosts answered, and new and fixed counts.

The collector also accepts a `scanner:` section in its local `collector.yaml`, for sites that are configured offline (see `deploy/collector/collector.yaml`). Central settings replace it once received.

### Network reach

The collector scans from where it sits. To cover other VLANs, route the collector to them and allow it through internal firewalls (TCP to the scanned ports, UDP 161). Scanning through a NAT or a stateful firewall works, but it shows only what that path allows.

### Nuclei

The Docker image is minimal and does not include Nuclei. On an LXC or VM collector:

```bash
curl -fsSL https://github.com/projectdiscovery/nuclei/releases/latest/download/nuclei_$(uname -s)_amd64.zip -o /tmp/nuclei.zip   # pick the release asset for your platform
unzip /tmp/nuclei.zip -d /usr/local/bin && nuclei -update-templates
```

Then tick *Run Nuclei on web services*, or set `nuclei.path` if the binary is elsewhere.

## API

| | |
|---|---|
| `PATCH /api/v1/tenants/{c}/collectors/{id}` `{"scan": {...}}` | Set scan settings (`null` turns scanning off). BlackHawk admins only |
| `POST /api/v1/tenants/{c}/collectors/{id}/scan` | Scan now |
| `GET /api/v1/tenants/{c}/scans` | Scan runs |
| `GET /api/v1/tenants/{c}/assets` | Scanned hosts and services |
| `GET /api/v1/tenants/{c}/vulnerabilities?status=open` | Findings (scanner and imported) |
| `PATCH /api/v1/tenants/{c}/vulnerabilities/{id}` `{"status": "accepted", "note": "..."}` | Accept, fix or reopen |
| `POST /api/v1/collectors/scan-results` | Collector upload (collector token) |

The settings object accepts these fields: `enabled`, `targets`, `exclude`, `ports` (`common`, `extended` or a list), `interval` (`12h`, `24h`, `3d`, `7d`), `window`, `rate`, `concurrency`, `timeout_ms`, `max_hosts`, `allow_public`, `skip_udp` and `nuclei` (`{enabled, path, severity}`).
