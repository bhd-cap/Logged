# Investigating incidents

Logged does the routine lookups for each incident, so an analyst can decide quickly whether it's real and close it. This page covers the address details on incidents, the client DNS servers that name internal hosts, and the clickable maps.

## Addresses in an incident

Every incident page lists the incident's IP addresses under **Addresses in this incident**. The most suspicious come first. For each address it shows:

| | Public addresses | Internal addresses |
|---|---|---|
| **Name** | Public reverse DNS (PTR) | The client's own DNS servers, through its collector (below); otherwise the scanner's hostname |
| **Owner** | Registered organization, network range, country, abuse contact and registration date, from the regional internet registry (RDAP: ARIN, RIPE, APNIC, LACNIC, AFRINIC) | |
| **Kind of network** | Cloud (Microsoft, Google, AWS, Oracle), CDN (Cloudflare, Akamai, Fastly), SaaS, or a hosting provider. Hosting providers are flagged because anyone can rent a server there, which makes them common for C2, phishing and scanning. | |
| **Threat intel** | The indicator it matches (exact address or listed range), with the threat, source and reference | |
| **Host** | | OS, open ports and open vulnerability findings from the scanner, including known-exploited CVEs |
| **Activity** | For the last 30 days: event count, first and last seen, firewall allows and blocks, data sent and received, ports, and the internal hosts and users that talked to it | Same |
| **Incidents** | Other incidents the address appears in | Same |

Above the details, a few short notes summarize what matters. They are ordered: threats first, then things to check, then background, then what looks expected. Examples:

- *On a threat-intel list (ThreatFox): Cobalt Strike.*
- *A hosting provider: … treat connections to it with more suspicion than ones to a big cloud service.*
- *First seen 3 hours ago: new for this client in the last 30 days.*
- *The firewall blocked 12 connections but allowed 40.*
- *This host has a known-exploited vulnerability open.*
- *Microsoft: Microsoft 365, Azure or Windows services. Usually expected traffic.*

Each address links to its address page, to a search of its events, to the registry record, to VirusTotal and AbuseIPDB, and to **Alert on this address**, which opens the rule builder with the address filled in.

If an address turns out to be a known-good system (a scanner, a backup server, a partner), **Allowlist this address** adds it to the allowlist, so it stops raising Logged's detections ([DETECTIONS.md](DETECTIONS.md#allowlist-known-good-addresses)). Addresses already on it are marked **Allowlisted**, with the entry's name and reason.

The same panel is at the top of every IP address page (**About this address**).

The AI incident summary ([AI.md](AI.md)) also gets each public address's owner, from the lookup cache, so its summary can say "a hosting provider in Russia" instead of a bare address.

### Lookups and limits

- At most 30 addresses per request; activity is gathered for the first 15.
- Registry answers are cached for 7 days; a failed lookup is retried after 10 minutes. At most 4 registry requests run at once.
- A slow registry or DNS server leaves a gap, not a hang: the whole lookup gives up after 10 seconds and says which part didn't finish.
- The cloud server needs outbound HTTPS to `data.iana.org` and the registries' RDAP servers (`rdap.arin.net`, `rdap.db.ripe.net`, `rdap.apnic.net`, `rdap.lacnic.net`, `rdap.afrinic.net`), and DNS for public reverse lookups.

## Client DNS servers (internal names)

Internal addresses like `10.10.1.39` only mean something to the client's own DNS. Logged asks it through the client's on-site collector, so nothing internal is exposed to the internet.

1. In **Settings → Clients → Edit**, fill in **Internal DNS servers**: up to 5, one per line, as an address or `address:port`. For Active Directory, use the domain controllers.
2. Make sure the client has a collector online. Within a minute it opens a lookup channel to the cloud (the same long-poll used for Active Directory sign-in, outbound HTTPS only).
3. The collector must be able to reach the DNS servers on port 53 (UDP and TCP).

When an analyst opens an incident, the server sends the internal addresses to one of the client's online collectors. The collector asks the DNS servers for PTR records (8 at a time, 3 seconds each, 100 at most) and sends the names back. Names are cached for an hour, misses for 10 minutes.

Reverse lookups need PTR records. If names don't appear, check that reverse lookup zones exist for the client's subnets and that DHCP registers PTR records (in Windows DHCP: *Always dynamically update DNS records*).

If no collector is online, or the servers aren't set, the panel says so and falls back to the scanner's hostname.

## Clickable maps

Every country with data on a map is clickable. You can also open it with the keyboard (Tab, then Enter) or from the map's **Table** view.

| Map | Clicking a country shows |
|---|---|
| **Identity → Where users sign in from** (successful or failed) | Sign-ins from that country: the source addresses with their owners and threat-intel matches, the accounts and outcomes, and the latest sign-in events |
| **Network → Where traffic goes** | Outbound connections to that country: the destination addresses with their owners, the internal hosts that connected (named by the client's DNS), data sent, and the latest events |
| **Network → Where inbound traffic comes from** | Inbound traffic from that country: the source addresses with their owners, what was targeted (address, port, firewall action), and the latest events |

**Open in search** runs the same filter in Search, for the full list. Country comes from GeoIP, so VPNs, proxies and cloud providers can make traffic look like it's from somewhere else; the owner column says who really runs each address.

## API

```http
POST /api/v1/tenants/{client}/ip-details
{"ips": ["203.0.113.66", "10.10.1.39"], "exclude_incident": "<incident id, optional>"}

GET /api/v1/tenants/{client}/ip/{ip}
```

Both need `events:read`. The answer for each address has `names`, `name_source` (`client DNS`, `public DNS` or `scanner`), `owner`, `network`, `country`, `city`, `intel`, `asset`, `activity`, `incidents`, `notes` (`level` is `bad`, `warn`, `info` or `good`) and `errors`.
