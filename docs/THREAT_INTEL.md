# Threat intelligence

Logged matches every incoming event against indicators: IP addresses, ranges, domains (including subdomains), URLs and file hashes. A match raises an alert named after the threat, such as *Threat intel match: 198.51.100.7 (Cobalt Strike, ThreatFox)*, and joins any incident on the same host, user or IP.

Indicators come from three places:

- **Feeds.** Public threat-intelligence feeds that Logged pulls on a schedule (below).
- **By hand.** Paste a list under **Settings → Threat intel → Active indicators**, or `POST /api/v1/intel`.
- **The API.** XDR, SOAR or TIP platforms can push indicators with an API key that has the `write` scope.

Each indicator applies to **all clients** or to **one client**. An API key issued for one client adds indicators for that client only.

## Feeds

**Settings → Threat intel → Feeds** lists the built-in catalog. Turning a feed on is a BlackHawk admin action.

| Feed | Lists | Key | Default check / expiry |
|---|---|---|---|
| **ThreatFox** (abuse.ch) | Malware C2 servers and payload hosts, named by malware family, with a confidence score | abuse.ch Auth-Key | 6 h / 30 days |
| **URLhaus** (abuse.ch) | Malware download URLs, tagged with the malware they deliver | abuse.ch Auth-Key | 6 h / 14 days |
| **MalwareBazaar** (abuse.ch) | SHA-256 hashes of new malware samples, by family | abuse.ch Auth-Key | 1 h / 90 days |
| **Feodo Tracker** (abuse.ch) | Botnet C2 servers (Emotet, QakBot, Pikabot and others) | none | 6 h / 30 days |
| **Spamhaus DROP** | Hijacked and criminal netblocks | none | 24 h / 7 days |
| **Emerging Threats compromised IPs** | Hosts seen attacking others | none | 24 h / 7 days |
| **CINS Army** | IP addresses with poor reputation across the CINS sensor network | none | 24 h / 3 days |
| **OpenPhish** | Active phishing URLs | none | 12 h / 7 days |
| **Tor exit nodes** | Current Tor exit relays (low severity: useful on sign-ins and admin access) | none | 12 h / 3 days |
| **AlienVault OTX** | Indicators from the OTX pulses your account follows, named by adversary or malware family | OTX API key | 12 h / 30 days |
| **Custom feed** | Any public text file with one indicator per line | | you choose |

**Keys.** Since October 2026, abuse.ch requires a free Auth-Key for ThreatFox, URLhaus and MalwareBazaar. One key covers all three: create it at https://auth.abuse.ch/. Paste keys under **Feed keys**. They are encrypted at rest and never shown again.

**What gets filtered out.** Private and reserved addresses, ranges larger than a /8, a short list of shared platforms that feeds sometimes list by mistake (Google, Microsoft, GitHub, Dropbox, Discord and similar), duplicates, and ThreatFox reports below the minimum confidence (50% by default).

**Custom feeds** must be on the public internet. Logged refuses URLs that resolve to private addresses.

## Review first, or apply automatically

Each feed has a mode.

**Hold for review** (the default). Every pull lands in **Top threats**: the indicators grouped by the threat they belong to and ranked by size and recency. For each threat you see the indicator types, how many arrived in the last 24 hours, which feeds report it and whether it's already applied. Click a threat to see its indicators.

From there, select one or more threats and choose **Apply**:

- **All clients, including ones added later**, or **chosen clients**.
- **Expire after** a number of days. If you leave it blank, each feed's own setting is used.
- **Keep applying new indicators for these threats as feeds report them.** Use this for the threats you always want, such as Cobalt Strike or QakBot. Every later pull applies their new indicators to the same clients without waiting for review.

**Withdraw** removes a threat's indicators from every client and stops applying it automatically.

**Apply automatically.** Every indicator in each pull is applied to the feed's clients (all, or the ones chosen). This suits curated, low-noise feeds: Feodo Tracker and Spamhaus DROP are good candidates.

Applying again renews an indicator's expiry. Indicators that drop off a feed therefore age out on their own, and expired ones are removed an hour or so later.

BlackHawk analysts who are limited to some clients can review threats and apply them to their own clients. Applying to all clients, or turning on automatic apply for a threat, needs access to every client.

## Headless setup

```bash
LOGGED_INTEL_FEEDS="feodo:auto,spamhaus-drop:auto,threatfox,urlhaus,malwarebazaar"   # review is the default mode
LOGGED_ABUSECH_KEY=...    # abuse.ch Auth-Key
LOGGED_OTX_KEY=...        # optional
```

These apply only on first start, before any feed is configured in the dashboard. After that, the dashboard settings win.

## API

| Endpoint | |
|---|---|
| `GET /api/v1/intel?q=&limit=` | Active indicators (newest first), counts by source |
| `POST /api/v1/intel`, `DELETE /api/v1/intel/{id}` | Add or remove by hand |
| `GET /api/v1/intel/feeds` | Catalog, subscriptions, last pull, key status |
| `PUT /api/v1/intel/feeds/{id}` | `{enabled, mode: "review"\|"auto", tenant_ids, interval_hours, ttl_days, min_confidence}` (admins) |
| `POST /api/v1/intel/feeds/{id}/pull` | Pull now |
| `POST /api/v1/intel/feeds`, `DELETE /api/v1/intel/feeds/{id}` | Add or remove a custom feed (admins) |
| `PUT /api/v1/intel/feed-keys` | `{provider: "abusech"\|"otx", key}`; an empty key removes it (admins) |
| `GET /api/v1/intel/threats?feed=&q=` | Staged threats, with how much is applied and where |
| `GET /api/v1/intel/threats/indicators?threat=` | A threat's staged indicators |
| `POST /api/v1/intel/apply` | `{threats: [...], tenant_ids: [] (all clients), ttl_days?, automatic?}`, or `{feed, all: true, …}` to apply a whole feed |
| `POST /api/v1/intel/withdraw` | `{threat, tenant_ids?}` |

## Using matches in rules and search

Each event that matches an indicator when it arrives is tagged with `attrs.intel_threat`, `attrs.intel_source`, `attrs.intel_type`, `attrs.intel_value` and `attrs.intel_severity`. Search on them (`attrs.intel_threat:*cobalt*`), or build rules on them in the rule builder, for example *allowed connections to any threat* or *only this threat family* ([DETECTIONS.md](DETECTIONS.md#detection-syntax)).
