// Package intelfeed pulls indicators from public threat-intelligence feeds,
// normalizes them and groups them by the threat they belong to (a malware
// family, a botnet, phishing, Tor), so analysts can review "the top threats
// this week" and apply them to every client or to chosen clients.
package intelfeed

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/bhd-cap/logged/internal/schema"
)

// Feed is a catalog entry (or a custom feed an admin added).
type Feed struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Provider    string   `json:"provider"`
	Lists       string   `json:"lists"` // what it contains, in a few words
	Description string   `json:"description"`
	Homepage    string   `json:"homepage,omitempty"`
	Types       []string `json:"types"`
	// Key names the credential the feed needs ("abusech", "otx"); "" = none.
	Key string `json:"key,omitempty"`
	// Defaults for a new subscription.
	Severity      uint8 `json:"severity"`
	TTLDays       int   `json:"ttl_days"`
	IntervalHours int   `json:"interval_hours"`
	// Threat names every indicator when the feed has a single theme.
	Threat     string `json:"threat,omitempty"`
	Confidence bool   `json:"confidence,omitempty"` // items carry a 0-100 confidence
	Custom     bool   `json:"custom,omitempty"`

	Format string `json:"format"`
	URL    string `json:"url"`
}

// Item is one normalized indicator from a feed.
type Item struct {
	Type       string    `json:"t"`
	Value      string    `json:"v"`
	Threat     string    `json:"th,omitempty"`
	Severity   uint8     `json:"s,omitempty"`
	Confidence int       `json:"c,omitempty"`
	Seen       time.Time `json:"at,omitzero"`
	Ref        string    `json:"r,omitempty"`
}

// Keys explains the credentials feeds use.
var Keys = map[string]struct{ Name, Help, URL string }{
	"abusech": {"abuse.ch Auth-Key", "Free. One key covers ThreatFox, URLhaus and MalwareBazaar.", "https://auth.abuse.ch/"},
	"otx":     {"AlienVault OTX API key", "Free with an OTX account. Pulls the pulses you subscribe to.", "https://otx.alienvault.com/"},
}

// Catalog lists the built-in feeds: widely used, free sources.
func Catalog() []Feed {
	return []Feed{
		{ID: "threatfox", Name: "ThreatFox", Provider: "abuse.ch", Lists: "Malware C2 servers and payload hosts",
			Description: "Community-reported indicators tied to named malware families (Cobalt Strike, AsyncRAT, Lumma and others), with a confidence score.",
			Homepage:    "https://threatfox.abuse.ch/", Types: []string{"ip", "domain", "url", "hash"}, Key: "abusech",
			Severity: schema.SevHigh, TTLDays: 30, IntervalHours: 6, Confidence: true, Format: "threatfox_api", URL: "https://threatfox-api.abuse.ch/api/v1/"},
		{ID: "urlhaus", Name: "URLhaus", Provider: "abuse.ch", Lists: "Malware download URLs",
			Description: "URLs serving malware right now, tagged with the malware they deliver.",
			Homepage:    "https://urlhaus.abuse.ch/", Types: []string{"url"}, Key: "abusech",
			Severity: schema.SevHigh, TTLDays: 14, IntervalHours: 6, Format: "urlhaus_api", URL: "https://urlhaus-api.abuse.ch/v1/urls/recent/"},
		{ID: "malwarebazaar", Name: "MalwareBazaar", Provider: "abuse.ch", Lists: "Malware file hashes",
			Description: "SHA-256 hashes of the newest malware samples, named by family. Matches endpoint and email events that carry file hashes.",
			Homepage:    "https://bazaar.abuse.ch/", Types: []string{"hash"}, Key: "abusech",
			Severity: schema.SevHigh, TTLDays: 90, IntervalHours: 1, Format: "bazaar_api", URL: "https://mb-api.abuse.ch/api/v1/"},
		{ID: "feodo", Name: "Feodo Tracker", Provider: "abuse.ch", Lists: "Botnet C2 servers",
			Description: "Command-and-control servers for banking trojans and loaders (Emotet, QakBot, Pikabot and others).",
			Homepage:    "https://feodotracker.abuse.ch/", Types: []string{"ip"},
			Severity: schema.SevHigh, TTLDays: 30, IntervalHours: 6, Format: "feodo_json", URL: "https://feodotracker.abuse.ch/downloads/ipblocklist.json"},
		{ID: "spamhaus-drop", Name: "Spamhaus DROP", Provider: "Spamhaus", Lists: "Hijacked and criminal netblocks",
			Description: "Address ranges controlled by spammers and cybercriminals. Spamhaus recommends dropping all traffic to and from them.",
			Homepage:    "https://www.spamhaus.org/blocklists/do-not-route-or-peer/", Types: []string{"cidr"}, Threat: "Spamhaus DROP netblock",
			Severity: schema.SevMedium, TTLDays: 7, IntervalHours: 24, Format: "spamhaus_drop", URL: "https://www.spamhaus.org/drop/drop_v4.json"},
		{ID: "et-compromised", Name: "Emerging Threats compromised IPs", Provider: "Proofpoint", Lists: "Compromised hosts",
			Description: "Hosts seen attacking others. Useful on firewall allow events; noisy on blocked inbound scans.",
			Homepage:    "https://rules.emergingthreats.net/", Types: []string{"ip"}, Threat: "Compromised host (Emerging Threats)",
			Severity: schema.SevMedium, TTLDays: 7, IntervalHours: 24, Format: "plain", URL: "https://rules.emergingthreats.net/blockrules/compromised-ips.txt"},
		{ID: "cins", Name: "CINS Army", Provider: "Sentinel IPS", Lists: "Malicious scanners and attackers",
			Description: "IP addresses with poor reputation across the CINS sensor network. Best for spotting allowed inbound connections from known bad actors.",
			Homepage:    "https://cinsscore.com/", Types: []string{"ip"}, Threat: "CINS Army bad actor",
			Severity: schema.SevMedium, TTLDays: 3, IntervalHours: 24, Format: "plain", URL: "https://cinsscore.com/list/ci-badguys.txt"},
		{ID: "openphish", Name: "OpenPhish", Provider: "OpenPhish", Lists: "Phishing sites",
			Description: "Active phishing URLs from the OpenPhish community feed.",
			Homepage:    "https://openphish.com/", Types: []string{"url"}, Threat: "Phishing site",
			Severity: schema.SevMedium, TTLDays: 7, IntervalHours: 12, Format: "plain", URL: "https://raw.githubusercontent.com/openphish/public_feed/refs/heads/main/feed.txt"},
		{ID: "tor-exits", Name: "Tor exit nodes", Provider: "Tor Project", Lists: "Anonymizer exits",
			Description: "Current Tor exit relays. Not malicious by itself; flags sign-ins and admin access coming through Tor.",
			Homepage:    "https://check.torproject.org/", Types: []string{"ip"}, Threat: "Tor exit node",
			Severity: schema.SevLow, TTLDays: 3, IntervalHours: 12, Format: "plain", URL: "https://check.torproject.org/torbulkexitlist"},
		{ID: "otx", Name: "AlienVault OTX pulses", Provider: "LevelBlue", Lists: "Your subscribed OTX pulses",
			Description: "Indicators from the OTX pulses your account follows, named by adversary or malware family.",
			Homepage:    "https://otx.alienvault.com/", Types: []string{"ip", "cidr", "domain", "url", "hash"}, Key: "otx",
			Severity: schema.SevMedium, TTLDays: 30, IntervalHours: 12, Format: "otx_pulses", URL: "https://otx.alienvault.com/api/v1/pulses/subscribed"},
	}
}

// Lookup returns the catalog feed with this id.
func Lookup(id string) (Feed, bool) {
	for _, f := range Catalog() {
		if f.ID == id {
			return f, true
		}
	}
	return Feed{}, false
}

// MaxBytes caps a single download.
const MaxBytes = 64 << 20

// Fetch downloads and parses a feed.
func Fetch(ctx context.Context, hc *http.Client, f Feed, key string) ([]Item, error) {
	if f.Key != "" && key == "" {
		return nil, fmt.Errorf("%s needs a %s", f.Name, Keys[f.Key].Name)
	}
	if hc == nil {
		hc = &http.Client{Timeout: 2 * time.Minute}
	}
	if f.Format == "otx_pulses" {
		return fetchOTX(ctx, hc, f, key)
	}
	var req *http.Request
	var err error
	switch f.Format {
	case "threatfox_api":
		req, err = http.NewRequestWithContext(ctx, "POST", f.URL, strings.NewReader(`{"query":"get_iocs","days":3}`))
		if req != nil {
			req.Header.Set("Content-Type", "application/json")
		}
	case "bazaar_api":
		req, err = http.NewRequestWithContext(ctx, "POST", f.URL, strings.NewReader("query=get_recent&selector=time"))
		if req != nil {
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
	default:
		req, err = http.NewRequestWithContext(ctx, "GET", f.URL, nil)
	}
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "Logged-ThreatIntel/1.0")
	if f.Key == "abusech" {
		req.Header.Set("Auth-Key", key)
	}
	resp, err := hc.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 300))
		msg := strings.TrimSpace(string(b))
		if resp.StatusCode == 401 || resp.StatusCode == 403 {
			return nil, fmt.Errorf("%s refused the request (%d): check the %s", f.Name, resp.StatusCode, firstNonEmpty(Keys[f.Key].Name, "feed's access"))
		}
		return nil, fmt.Errorf("%s returned %d: %s", f.Name, resp.StatusCode, msg)
	}
	return Parse(f, io.LimitReader(resp.Body, MaxBytes))
}

// Parse reads a feed body.
func Parse(f Feed, r io.Reader) ([]Item, error) {
	var items []Item
	var err error
	switch f.Format {
	case "threatfox_api":
		items, err = parseThreatFox(r)
	case "urlhaus_api":
		items, err = parseURLhaus(r)
	case "bazaar_api":
		items, err = parseBazaar(r)
	case "feodo_json":
		items, err = parseFeodo(r)
	case "spamhaus_drop":
		items, err = parseDrop(r)
	case "otx_pulses":
		var p otxPage
		if err = json.NewDecoder(r).Decode(&p); err == nil {
			items = p.items()
		}
	case "plain", "":
		items, err = parsePlain(r)
	default:
		return nil, fmt.Errorf("unknown feed format %q", f.Format)
	}
	if err != nil {
		return nil, fmt.Errorf("%s: unexpected data: %w", f.Name, err)
	}
	return clean(f, items), nil
}

// Normalize validates items, fills the feed's defaults and drops duplicates.
func Normalize(f Feed, items []Item) []Item { return clean(f, items) }

// clean validates, fills defaults and de-duplicates.
func clean(f Feed, items []Item) []Item {
	seen := map[string]bool{}
	out := items[:0]
	for _, it := range items {
		it.Value = strings.TrimSpace(it.Value)
		if it.Type == "" {
			it.Type = GuessType(it.Value)
		}
		if it.Type == "domain" || it.Type == "hash" {
			it.Value = strings.ToLower(strings.TrimSuffix(it.Value, "."))
		}
		if it.Type == "" || !Valid(it.Type, it.Value) || benign(it.Type, it.Value) {
			continue
		}
		k := it.Type + "|" + strings.ToLower(it.Value)
		if seen[k] {
			continue
		}
		seen[k] = true
		if it.Threat == "" {
			it.Threat = firstNonEmpty(f.Threat, f.Name)
		}
		if it.Severity == 0 {
			it.Severity = f.Severity
		}
		out = append(out, it)
	}
	return out
}

// benign drops values that would match normal traffic everywhere.
func benign(typ, v string) bool {
	switch typ {
	case "ip":
		ip := net.ParseIP(v)
		return ip == nil || schema.IsPrivateIP(v) || ip.IsLoopback() || ip.IsUnspecified() || ip.IsMulticast()
	case "cidr":
		_, n, err := net.ParseCIDR(v)
		if err != nil {
			return true
		}
		ones, bits := n.Mask.Size()
		return bits == 32 && ones < 8 || bits == 128 && ones < 16 || schema.IsPrivateIP(n.IP.String())
	case "domain":
		return !strings.Contains(v, ".") || commonDomains[v]
	}
	return false
}

// commonDomains are shared platforms that feeds sometimes list by mistake;
// matching them would alert on everyone's normal traffic.
var commonDomains = map[string]bool{
	"google.com": true, "www.google.com": true, "microsoft.com": true, "login.microsoftonline.com": true, "office.com": true,
	"github.com": true, "raw.githubusercontent.com": true, "drive.google.com": true, "docs.google.com": true, "dropbox.com": true,
	"www.dropbox.com": true, "onedrive.live.com": true, "1drv.ms": true, "sharepoint.com": true, "discord.com": true, "cdn.discordapp.com": true,
	"t.me": true, "telegram.org": true, "pastebin.com": true, "bit.ly": true, "amazonaws.com": true, "cloudflare.com": true, "windows.net": true,
}

// GuessType infers an indicator's type from its value.
func GuessType(v string) string {
	v = strings.TrimSpace(v)
	switch {
	case net.ParseIP(v) != nil:
		return "ip"
	case strings.Contains(v, "/") && !strings.Contains(v, "://"):
		if _, _, err := net.ParseCIDR(v); err == nil {
			return "cidr"
		}
	case strings.Contains(v, "://"):
		return "url"
	case isHex(v) && (len(v) == 32 || len(v) == 40 || len(v) == 64):
		return "hash"
	case strings.Contains(v, ".") && !strings.ContainsAny(v, " @"):
		return "domain"
	}
	return ""
}

// Valid checks a value against its type.
func Valid(typ, v string) bool {
	switch typ {
	case "ip":
		return net.ParseIP(v) != nil
	case "cidr":
		_, _, err := net.ParseCIDR(v)
		return err == nil
	case "hash":
		return isHex(v) && (len(v) == 32 || len(v) == 40 || len(v) == 64)
	case "domain":
		return len(v) < 254 && strings.Contains(v, ".") && !strings.ContainsAny(v, " /@:")
	case "url":
		u, err := url.Parse(v)
		return err == nil && u.Host != "" && (u.Scheme == "http" || u.Scheme == "https") && len(v) < 2048
	}
	return false
}

func isHex(s string) bool {
	for _, c := range s {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F') {
			return false
		}
	}
	return s != ""
}

func firstNonEmpty(v ...string) string {
	for _, s := range v {
		if s != "" {
			return s
		}
	}
	return ""
}

// ---------------------------------------------------------------------------
// formats

func parsePlain(r io.Reader) ([]Item, error) {
	var out []Item
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || line[0] == '#' || line[0] == ';' || strings.HasPrefix(line, "//") {
			continue
		}
		f := strings.Fields(line)
		v := strings.TrimRight(f[0], ",;")
		out = append(out, Item{Value: v})
	}
	return out, sc.Err()
}

func parseDrop(r io.Reader) ([]Item, error) {
	var out []Item
	dec := json.NewDecoder(r)
	for {
		var row struct {
			CIDR  string `json:"cidr"`
			SBLID string `json:"sblid"`
			Type  string `json:"type"`
		}
		if err := dec.Decode(&row); err == io.EOF {
			break
		} else if err != nil {
			return out, err
		}
		if row.CIDR == "" || row.Type == "metadata" {
			continue
		}
		out = append(out, Item{Type: "cidr", Value: row.CIDR, Ref: row.SBLID})
	}
	return out, nil
}

func parseFeodo(r io.Reader) ([]Item, error) {
	var rows []struct {
		IP         string `json:"ip_address"`
		Status     string `json:"status"`
		LastOnline string `json:"last_online"`
		FirstSeen  string `json:"first_seen"`
		Malware    string `json:"malware"`
	}
	if err := json.NewDecoder(r).Decode(&rows); err != nil {
		return nil, err
	}
	cutoff := time.Now().AddDate(0, 0, -30)
	var out []Item
	for _, x := range rows {
		last, _ := time.Parse("2006-01-02", x.LastOnline)
		if x.Status != "online" && (last.IsZero() || last.Before(cutoff)) {
			continue // long-dead C2s mostly belong to someone else by now
		}
		it := Item{Type: "ip", Value: x.IP, Threat: x.Malware, Seen: last}
		if x.Status == "online" {
			it.Seen = time.Now().UTC().Truncate(time.Hour)
		}
		out = append(out, it)
	}
	return out, nil
}

func abuseTime(s string) time.Time {
	s = strings.TrimSuffix(strings.TrimSpace(s), " UTC")
	t, _ := time.Parse("2006-01-02 15:04:05", s)
	return t
}

func parseThreatFox(r io.Reader) ([]Item, error) {
	var p struct {
		Status string          `json:"query_status"`
		Data   json.RawMessage `json:"data"`
	}
	if err := json.NewDecoder(r).Decode(&p); err != nil {
		return nil, err
	}
	if p.Status == "no_result" {
		return nil, nil
	}
	if p.Status != "ok" {
		return nil, fmt.Errorf("query_status %q", p.Status)
	}
	var rows []struct {
		IOC        string   `json:"ioc"`
		IOCType    string   `json:"ioc_type"`
		ThreatType string   `json:"threat_type"`
		Malware    string   `json:"malware_printable"`
		MalwareID  string   `json:"malware"`
		Confidence int      `json:"confidence_level"`
		FirstSeen  string   `json:"first_seen"`
		LastSeen   *string  `json:"last_seen"`
		Reference  string   `json:"reference"`
		ID         any      `json:"id"`
		Tags       []string `json:"tags"`
	}
	if err := json.Unmarshal(p.Data, &rows); err != nil {
		return nil, err
	}
	out := make([]Item, 0, len(rows))
	for _, x := range rows {
		it := Item{Value: x.IOC, Threat: firstNonEmpty(x.Malware, x.MalwareID), Confidence: x.Confidence, Seen: abuseTime(x.FirstSeen)}
		if x.LastSeen != nil {
			if t := abuseTime(*x.LastSeen); !t.IsZero() {
				it.Seen = t
			}
		}
		if it.Threat == "Unknown malware" {
			it.Threat = "Unattributed malware"
		}
		switch x.IOCType {
		case "ip:port":
			it.Type = "ip"
			if h, _, err := net.SplitHostPort(x.IOC); err == nil {
				it.Value = h
			}
		case "domain":
			it.Type = "domain"
		case "url":
			it.Type = "url"
		case "md5_hash", "sha1_hash", "sha256_hash":
			it.Type = "hash"
		default:
			continue
		}
		if x.ThreatType == "botnet_cc" {
			it.Severity = schema.SevHigh
		}
		if x.ID != nil {
			it.Ref = fmt.Sprintf("https://threatfox.abuse.ch/ioc/%v/", x.ID)
		}
		out = append(out, it)
	}
	return out, nil
}

// genericTags are URLhaus/MalwareBazaar tags that describe a file, not a threat.
var genericTags = map[string]bool{
	"exe": true, "elf": true, "dll": true, "zip": true, "rar": true, "7z": true, "iso": true, "lnk": true, "js": true, "vbs": true, "ps1": true,
	"powershell": true, "doc": true, "docx": true, "xls": true, "xlsx": true, "pdf": true, "hta": true, "msi": true, "bat": true, "sh": true,
	"32": true, "64": true, "32-bit": true, "64-bit": true, "arm": true, "arm7": true, "aarch64": true, "mips": true, "mipsel": true, "x86": true,
	"x86-64": true, "sh4": true, "ppc": true, "m68k": true, "sparc": true, "ascii": true, "encrypted": true, "opendir": true, "geofenced": true,
	"payload": true, "malware": true, "dropper": true, "loader": true, "stealer": true, "rat": true, "botnet": true, "github": true,
	"dropbox": true, "google-drive": true, "discord": true, "signed": true, "unsigned": true,
}

func threatFromTags(tags []string) string {
	for _, t := range tags {
		lt := strings.ToLower(strings.TrimSpace(t))
		if lt == "" || genericTags[lt] || strings.HasPrefix(lt, "as") && isDigits(lt[2:]) || len(lt) == 2 {
			continue // AS numbers and country codes
		}
		return strings.TrimSpace(t)
	}
	return ""
}

func isDigits(s string) bool {
	for _, c := range s {
		if c < '0' || c > '9' {
			return false
		}
	}
	return s != ""
}

func parseURLhaus(r io.Reader) ([]Item, error) {
	var p struct {
		Status string `json:"query_status"`
		URLs   []struct {
			URL       string   `json:"url"`
			Status    string   `json:"url_status"`
			Threat    string   `json:"threat"`
			DateAdded string   `json:"date_added"`
			Ref       string   `json:"urlhaus_reference"`
			Tags      []string `json:"tags"`
		} `json:"urls"`
	}
	if err := json.NewDecoder(r).Decode(&p); err != nil {
		return nil, err
	}
	if p.Status != "ok" && p.Status != "no_results" {
		return nil, fmt.Errorf("query_status %q", p.Status)
	}
	var out []Item
	for _, x := range p.URLs {
		if x.Status == "offline" {
			continue
		}
		out = append(out, Item{Type: "url", Value: x.URL, Threat: firstNonEmpty(threatFromTags(x.Tags), "Malware download URL"), Seen: abuseTime(x.DateAdded), Ref: x.Ref})
	}
	return out, nil
}

func parseBazaar(r io.Reader) ([]Item, error) {
	var p struct {
		Status string `json:"query_status"`
		Data   []struct {
			SHA256    string   `json:"sha256_hash"`
			Signature *string  `json:"signature"`
			FirstSeen string   `json:"first_seen"`
			Tags      []string `json:"tags"`
		} `json:"data"`
	}
	if err := json.NewDecoder(r).Decode(&p); err != nil {
		return nil, err
	}
	if p.Status == "no_results" {
		return nil, nil
	}
	if p.Status != "ok" {
		return nil, fmt.Errorf("query_status %q", p.Status)
	}
	var out []Item
	for _, x := range p.Data {
		th := ""
		if x.Signature != nil {
			th = *x.Signature
		}
		out = append(out, Item{Type: "hash", Value: x.SHA256, Threat: firstNonEmpty(th, threatFromTags(x.Tags), "Malware sample"), Seen: abuseTime(x.FirstSeen),
			Ref: "https://bazaar.abuse.ch/sample/" + x.SHA256 + "/"})
	}
	return out, nil
}

// ---------------------------------------------------------------------------
// AlienVault OTX

type otxPage struct {
	Results []struct {
		Name      string            `json:"name"`
		ID        string            `json:"id"`
		Adversary string            `json:"adversary"`
		Modified  string            `json:"modified"`
		Malware   []json.RawMessage `json:"malware_families"`
		Inds      []struct {
			Indicator string `json:"indicator"`
			Type      string `json:"type"`
		} `json:"indicators"`
	} `json:"results"`
	Next *string `json:"next"`
}

func (p otxPage) items() []Item {
	var out []Item
	for _, pulse := range p.Results {
		th := pulse.Adversary
		for _, m := range pulse.Malware {
			if th != "" {
				break
			}
			var s string
			var o struct {
				DisplayName string `json:"display_name"`
			}
			if json.Unmarshal(m, &s) == nil {
				th = s
			} else if json.Unmarshal(m, &o) == nil {
				th = o.DisplayName
			}
		}
		th = firstNonEmpty(th, pulse.Name)
		seen, _ := time.Parse("2006-01-02T15:04:05.999999", pulse.Modified)
		for _, ind := range pulse.Inds {
			typ := map[string]string{"IPv4": "ip", "IPv6": "ip", "CIDR": "cidr", "domain": "domain", "hostname": "domain", "URL": "url",
				"FileHash-MD5": "hash", "FileHash-SHA1": "hash", "FileHash-SHA256": "hash"}[ind.Type]
			if typ == "" {
				continue
			}
			out = append(out, Item{Type: typ, Value: ind.Indicator, Threat: th, Seen: seen, Ref: "https://otx.alienvault.com/pulse/" + pulse.ID})
		}
	}
	return out
}

func fetchOTX(ctx context.Context, hc *http.Client, f Feed, key string) ([]Item, error) {
	u := f.URL + "?limit=50&modified_since=" + url.QueryEscape(time.Now().UTC().AddDate(0, 0, -14).Format("2006-01-02T15:04:05"))
	var all []Item
	for page := 0; page < 10 && u != ""; page++ {
		req, err := http.NewRequestWithContext(ctx, "GET", u, nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("X-OTX-API-KEY", key)
		req.Header.Set("User-Agent", "Logged-ThreatIntel/1.0")
		resp, err := hc.Do(req)
		if err != nil {
			return nil, err
		}
		body, err := io.ReadAll(io.LimitReader(resp.Body, MaxBytes))
		resp.Body.Close()
		if err != nil {
			return nil, err
		}
		if resp.StatusCode == 401 || resp.StatusCode == 403 {
			return nil, fmt.Errorf("OTX refused the request (%d): check the API key", resp.StatusCode)
		}
		if resp.StatusCode != 200 {
			return nil, fmt.Errorf("OTX returned %d", resp.StatusCode)
		}
		var p otxPage
		if err := json.NewDecoder(bytes.NewReader(body)).Decode(&p); err != nil {
			return nil, fmt.Errorf("OTX: unexpected data: %w", err)
		}
		all = append(all, p.items()...)
		u = ""
		if p.Next != nil && strings.HasPrefix(*p.Next, "https://otx.alienvault.com/") {
			u = *p.Next
		}
	}
	return clean(f, all), nil
}

// ---------------------------------------------------------------------------
// grouping

// Threat summarizes one threat's indicators across feeds.
type Threat struct {
	Name     string         `json:"name"`
	Count    int            `json:"count"`
	Types    map[string]int `json:"types"`
	Severity uint8          `json:"severity"`
	Feeds    []string       `json:"feeds"`
	LastSeen time.Time      `json:"last_seen,omitzero"`
	New24h   int            `json:"new_24h"`
}

// Sourced is an item with the feed it came from.
type Sourced struct {
	Item
	Feed string `json:"feed"`
}

// Group ranks threats: most indicators first, ties broken by recency.
func Group(items []Sourced, now time.Time) []Threat {
	by := map[string]*Threat{}
	feeds := map[string]map[string]bool{}
	for _, it := range items {
		name := it.Threat
		t := by[name]
		if t == nil {
			t = &Threat{Name: name, Types: map[string]int{}}
			by[name] = t
			feeds[name] = map[string]bool{}
		}
		t.Count++
		t.Types[it.Type]++
		if it.Severity > t.Severity {
			t.Severity = it.Severity
		}
		if it.Seen.After(t.LastSeen) {
			t.LastSeen = it.Seen
		}
		if !it.Seen.IsZero() && now.Sub(it.Seen) < 24*time.Hour {
			t.New24h++
		}
		feeds[name][it.Feed] = true
	}
	out := make([]Threat, 0, len(by))
	for name, t := range by {
		for f := range feeds[name] {
			t.Feeds = append(t.Feeds, f)
		}
		sort.Strings(t.Feeds)
		out = append(out, *t)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Count != out[j].Count {
			return out[i].Count > out[j].Count
		}
		if !out[i].LastSeen.Equal(out[j].LastSeen) {
			return out[i].LastSeen.After(out[j].LastSeen)
		}
		return out[i].Name < out[j].Name
	})
	return out
}
