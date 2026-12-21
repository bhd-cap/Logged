// Package enrich answers "what is this IP?" for an analyst: who owns it
// (RDAP, the registries' modern WHOIS), its reverse DNS name, what kind of
// network it is (cloud, CDN, hosting, ISP, Tor), and where it is. Results
// are cached; private addresses are left to the client's own DNS (through
// the collector) and asset inventory.
package enrich

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"
)

// Owner is who an address is registered to.
type Owner struct {
	Org        string    `json:"org,omitempty"`
	NetName    string    `json:"net_name,omitempty"`
	Handle     string    `json:"handle,omitempty"`
	Range      string    `json:"range,omitempty"` // CIDR (or start - end)
	Country    string    `json:"country,omitempty"`
	AbuseEmail string    `json:"abuse_email,omitempty"`
	Registry   string    `json:"registry,omitempty"` // arin, ripe, apnic, lacnic, afrinic
	Registered time.Time `json:"registered,omitzero"`
	Updated    time.Time `json:"updated,omitzero"`
	Link       string    `json:"link,omitempty"`
}

// Kinds of network, with what they usually mean for an investigation.
const (
	KindCloud   = "cloud"   // Microsoft, Google, Amazon, Oracle…
	KindCDN     = "cdn"     // Cloudflare, Akamai, Fastly…
	KindSaaS    = "saas"    // Zoom, Salesforce, Apple, Meta…
	KindHosting = "hosting" // VPS and dedicated-server providers
	KindPrivate = "private"
	KindOther   = ""
)

// Classification describes the network an owner runs.
type Classification struct {
	Kind string `json:"kind,omitempty"`
	Name string `json:"name,omitempty"` // "Microsoft"
	Note string `json:"note,omitempty"` // what it usually means
}

// knownNets maps owner-name fragments to well-known networks. Order matters:
// the first match wins.
var knownNets = []struct {
	match []string
	c     Classification
}{
	{[]string{"microsoft"}, Classification{KindCloud, "Microsoft", "Microsoft 365, Azure or Windows services. Usually expected traffic; check the host and user if it's a sign-in or a large upload."}},
	{[]string{"google"}, Classification{KindCloud, "Google", "Google services or Google Cloud. Usually expected; Google Cloud also hosts customer servers, so check the hostname."}},
	{[]string{"amazon", "aws"}, Classification{KindCloud, "Amazon Web Services", "AWS. Hosts countless customer servers, benign and malicious: the reverse DNS name and threat intel matter more than the owner."}},
	{[]string{"oracle"}, Classification{KindCloud, "Oracle Cloud", "Oracle Cloud Infrastructure: customer servers as well as Oracle services."}},
	{[]string{"cloudflare"}, Classification{KindCDN, "Cloudflare", "Cloudflare's network fronts millions of sites, including some malicious ones. The domain in the event says more than the address."}},
	{[]string{"akamai", "linode"}, Classification{KindCDN, "Akamai", "Akamai CDN (or Linode hosting, which Akamai owns): check the domain or hostname."}},
	{[]string{"fastly"}, Classification{KindCDN, "Fastly", "Fastly CDN. Usually a website or software download."}},
	{[]string{"zscaler"}, Classification{KindCDN, "Zscaler", "Zscaler security proxy. Usually the client's own web traffic."}},
	{[]string{"apple"}, Classification{KindSaaS, "Apple", "Apple services (updates, iCloud, push). Usually expected."}},
	{[]string{"facebook", "meta platforms"}, Classification{KindSaaS, "Meta", "Facebook, Instagram or WhatsApp."}},
	{[]string{"zoom video"}, Classification{KindSaaS, "Zoom", "Zoom meetings. Usually expected."}},
	{[]string{"salesforce"}, Classification{KindSaaS, "Salesforce", "Salesforce services."}},
	{[]string{"github"}, Classification{KindSaaS, "GitHub", "GitHub. Expected for developers; attackers also host tools on it."}},
	{[]string{"digitalocean", "ovh", "hetzner", "choopa", "vultr", "the constant company", "leaseweb", "m247", "contabo", "hostinger", "linode",
		"servers.com", "datacamp", "colocrossing", "psychz", "quadranet", "frantech", "buyvm", "hostwinds", "ionos", "scaleway", "online s.a.s",
		"selectel", "aeza", "pq hosting", "stark industries", "bulletproof", "kamatera", "interserver", "alibaba", "tencent"},
		Classification{KindHosting, "", "A hosting provider: anyone can rent a server here for a few dollars, so it's common for attacker infrastructure (C2, phishing, scanning). Treat connections to it with more suspicion than ones to a big cloud service."}},
}

// Classify names the kind of network from the owner.
func Classify(o *Owner) Classification {
	if o == nil {
		return Classification{}
	}
	s := strings.ToLower(o.Org + " " + o.NetName)
	for _, k := range knownNets {
		for _, m := range k.match {
			if strings.Contains(s, m) {
				c := k.c
				if c.Name == "" {
					c.Name = o.Org
				}
				return c
			}
		}
	}
	return Classification{}
}

// Private reports addresses that only the client's own DNS and inventory know.
func Private(ip string) bool {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return false
	}
	return a.IsPrivate() || a.IsLoopback() || a.IsLinkLocalUnicast() || a.IsUnspecified() ||
		(a.Is4() && a.As4()[0] == 100 && a.As4()[1]&0xc0 == 64) // carrier-grade NAT
}

// ---------------------------------------------------------------------------
// RDAP

// RDAP looks addresses up in the regional internet registries.
type RDAP struct {
	HTTP      *http.Client
	Bootstrap string // IANA bootstrap base (tests); default https://data.iana.org/rdap/
	TTL       time.Duration

	mu     sync.Mutex
	boot   map[int][]bootEntry // 4 or 6 -> prefixes
	bootAt time.Time
	cache  map[string]cached
	sem    chan struct{}
}

type bootEntry struct {
	prefix netip.Prefix
	base   string
}

type cached struct {
	owner *Owner
	err   error
	at    time.Time
}

// NewRDAP makes a client with a 7-day cache and at most 4 lookups at a time.
func NewRDAP() *RDAP {
	return &RDAP{HTTP: &http.Client{Timeout: 10 * time.Second}, TTL: 7 * 24 * time.Hour, cache: map[string]cached{}, sem: make(chan struct{}, 4)}
}

func (r *RDAP) bootstrapBase() string {
	if r.Bootstrap != "" {
		return strings.TrimRight(r.Bootstrap, "/") + "/"
	}
	return "https://data.iana.org/rdap/"
}

func (r *RDAP) loadBootstrap(ctx context.Context, v int) ([]bootEntry, error) {
	r.mu.Lock()
	if r.boot == nil {
		r.boot = map[int][]bootEntry{}
	}
	if b := r.boot[v]; b != nil && time.Since(r.bootAt) < 24*time.Hour {
		r.mu.Unlock()
		return b, nil
	}
	r.mu.Unlock()
	var doc struct {
		Services [][][]string `json:"services"`
	}
	if err := r.getJSON(ctx, fmt.Sprintf("%sipv%d.json", r.bootstrapBase(), v), &doc); err != nil {
		return nil, fmt.Errorf("registry directory: %w", err)
	}
	var entries []bootEntry
	for _, svc := range doc.Services {
		if len(svc) != 2 || len(svc[1]) == 0 {
			continue
		}
		base := svc[1][0]
		for _, u := range svc[1] { // prefer https
			if strings.HasPrefix(u, "https://") {
				base = u
				break
			}
		}
		for _, p := range svc[0] {
			if pfx, err := netip.ParsePrefix(p); err == nil {
				entries = append(entries, bootEntry{pfx, strings.TrimRight(base, "/") + "/"})
			}
		}
	}
	// most specific first
	sort.Slice(entries, func(i, j int) bool { return entries[i].prefix.Bits() > entries[j].prefix.Bits() })
	r.mu.Lock()
	r.boot[v], r.bootAt = entries, time.Now()
	r.mu.Unlock()
	return entries, nil
}

func (r *RDAP) getJSON(ctx context.Context, u string, out any) error {
	req, err := http.NewRequestWithContext(ctx, "GET", u, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/rdap+json, application/json")
	req.Header.Set("User-Agent", "Logged-Enrichment/1.0")
	resp, err := r.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode == 404 {
		return errNotFound
	}
	if resp.StatusCode == 429 {
		return errors.New("the registry is rate-limiting lookups; try again shortly")
	}
	if resp.StatusCode != 200 {
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return json.NewDecoder(io.LimitReader(resp.Body, 2<<20)).Decode(out)
}

var errNotFound = errors.New("not registered")

// Lookup returns who an address is registered to (cached).
func (r *RDAP) Lookup(ctx context.Context, ip string) (*Owner, error) {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return nil, fmt.Errorf("%q isn't an IP address", ip)
	}
	if Private(ip) {
		return nil, nil
	}
	key := a.Unmap().String()
	r.mu.Lock()
	c, ok := r.cache[key]
	r.mu.Unlock()
	if ok && time.Since(c.at) < r.TTL && (c.err == nil || time.Since(c.at) < 10*time.Minute) {
		return c.owner, c.err
	}
	select {
	case r.sem <- struct{}{}:
		defer func() { <-r.sem }()
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	owner, err := r.lookup(ctx, a.Unmap())
	if errors.Is(err, context.Canceled) {
		return nil, err
	}
	r.mu.Lock()
	if len(r.cache) > 100_000 {
		r.cache = map[string]cached{}
	}
	r.cache[key] = cached{owner, err, time.Now()}
	r.mu.Unlock()
	return owner, err
}

// Cached returns a cached answer without looking anything up.
func (r *RDAP) Cached(ip string) (*Owner, bool) {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return nil, false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	c, ok := r.cache[a.Unmap().String()]
	if !ok || c.err != nil || time.Since(c.at) > r.TTL {
		return nil, false
	}
	return c.owner, true
}

func (r *RDAP) lookup(ctx context.Context, a netip.Addr) (*Owner, error) {
	v := 4
	if a.Is6() {
		v = 6
	}
	boot, err := r.loadBootstrap(ctx, v)
	if err != nil {
		return nil, err
	}
	base := ""
	for _, e := range boot {
		if e.prefix.Contains(a) {
			base = e.base
			break
		}
	}
	if base == "" {
		return nil, errNotFound
	}
	var doc rdapIP
	if err := r.getJSON(ctx, base+"ip/"+a.String(), &doc); err != nil {
		return nil, err
	}
	o := doc.owner()
	o.Registry = registryOf(base)
	return o, nil
}

func registryOf(base string) string {
	for _, r := range []string{"arin", "ripe", "apnic", "lacnic", "afrinic"} {
		if strings.Contains(base, r) {
			return r
		}
	}
	return ""
}

type rdapEntity struct {
	Handle   string            `json:"handle"`
	Roles    []string          `json:"roles"`
	VCard    []json.RawMessage `json:"vcardArray"`
	Entities []rdapEntity      `json:"entities"`
}

type rdapIP struct {
	Handle  string `json:"handle"`
	Name    string `json:"name"`
	Start   string `json:"startAddress"`
	End     string `json:"endAddress"`
	Country string `json:"country"`
	CIDRs   []struct {
		V4     string `json:"v4prefix"`
		V6     string `json:"v6prefix"`
		Length int    `json:"length"`
	} `json:"cidr0_cidrs"`
	Entities []rdapEntity `json:"entities"`
	Events   []struct {
		Action string `json:"eventAction"`
		Date   string `json:"eventDate"`
	} `json:"events"`
	Links []struct {
		Rel  string `json:"rel"`
		Href string `json:"href"`
	} `json:"links"`
}

// vcard reads fn, kind and email from a jCard.
func (e rdapEntity) vcard() (fn, kind, email string) {
	if len(e.VCard) < 2 {
		return
	}
	var props [][]any
	if json.Unmarshal(e.VCard[1], &props) != nil {
		return
	}
	for _, p := range props {
		if len(p) < 4 {
			continue
		}
		name, _ := p[0].(string)
		val, _ := p[3].(string)
		switch name {
		case "fn":
			fn = val
		case "kind":
			kind = val
		case "email":
			if email == "" {
				email = val
			}
		}
	}
	return
}

func hasRole(roles []string, r string) bool {
	for _, x := range roles {
		if x == r {
			return true
		}
	}
	return false
}

func (d rdapIP) owner() *Owner {
	o := &Owner{NetName: d.Name, Handle: d.Handle, Country: d.Country}
	if len(d.CIDRs) > 0 {
		c := d.CIDRs[0]
		o.Range = fmt.Sprintf("%s/%d", c.V4+c.V6, c.Length)
	} else if d.Start != "" {
		o.Range = d.Start + " - " + d.End
	}
	// walk every entity: prefer a registrant that is an organization
	var regOrg, regAny string
	var walk func([]rdapEntity)
	walk = func(es []rdapEntity) {
		for _, e := range es {
			fn, kind, email := e.vcard()
			if hasRole(e.Roles, "registrant") && fn != "" {
				if kind == "org" && regOrg == "" {
					regOrg = fn
				}
				if regAny == "" && !strings.HasSuffix(strings.ToUpper(fn), "-MNT") {
					regAny = fn
				}
			}
			if hasRole(e.Roles, "abuse") && email != "" && o.AbuseEmail == "" {
				o.AbuseEmail = email
			}
			walk(e.Entities)
		}
	}
	walk(d.Entities)
	o.Org = firstNonEmpty(regOrg, regAny, d.Name)
	for _, ev := range d.Events {
		t, err := time.Parse(time.RFC3339, ev.Date)
		if err != nil {
			continue
		}
		switch ev.Action {
		case "registration":
			o.Registered = t.UTC()
		case "last changed":
			o.Updated = t.UTC()
		}
	}
	for _, l := range d.Links {
		if l.Rel == "self" && strings.HasPrefix(l.Href, "https://") { // shown as a link: never another scheme
			o.Link = l.Href
		}
	}
	return o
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
// reverse DNS

// PTR resolves reverse DNS names with a cache.
type PTR struct {
	Resolver *net.Resolver
	TTL      time.Duration

	mu    sync.Mutex
	cache map[string]cachedPTR
}

type cachedPTR struct {
	names []string
	at    time.Time
}

// NewPTR uses the system resolver with a one-hour cache.
func NewPTR() *PTR {
	return &PTR{Resolver: net.DefaultResolver, TTL: time.Hour, cache: map[string]cachedPTR{}}
}

// Lookup returns the names for an address ("" names are dropped; no error on NXDOMAIN).
func (p *PTR) Lookup(ctx context.Context, ip string) []string {
	p.mu.Lock()
	c, ok := p.cache[ip]
	p.mu.Unlock()
	if ok && time.Since(c.at) < p.TTL {
		return c.names
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	names, _ := p.Resolver.LookupAddr(ctx, ip)
	for i := range names {
		names[i] = strings.TrimSuffix(names[i], ".")
	}
	p.mu.Lock()
	if len(p.cache) > 100_000 {
		p.cache = map[string]cachedPTR{}
	}
	p.cache[ip] = cachedPTR{names, time.Now()}
	p.mu.Unlock()
	return names
}

// ResolverFor builds a resolver that asks specific DNS servers (a client's
// internal DNS, from the collector).
func ResolverFor(servers []string) *net.Resolver {
	var addrs []string
	for _, s := range servers {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		if _, _, err := net.SplitHostPort(s); err != nil {
			s = net.JoinHostPort(s, "53")
		}
		addrs = append(addrs, s)
	}
	var mu sync.Mutex
	next := 0
	return &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		mu.Lock()
		addr := addrs[next%len(addrs)]
		next++
		mu.Unlock()
		d := net.Dialer{Timeout: 2 * time.Second}
		return d.DialContext(ctx, network, addr)
	}}
}

// DNSRequest asks a collector to resolve addresses with the client's own DNS.
type DNSRequest struct {
	ID      string   `json:"id"`
	Servers []string `json:"servers"`
	IPs     []string `json:"ips"`
}

// DNSResult is the collector's answer.
type DNSResult struct {
	ID    string              `json:"id"`
	Names map[string][]string `json:"names"`
	Error string              `json:"error,omitempty"`
}

// ResolveAll answers a DNSRequest (at most 100 addresses, 8 at a time).
func ResolveAll(ctx context.Context, req DNSRequest) DNSResult {
	out := DNSResult{ID: req.ID, Names: map[string][]string{}}
	if len(req.Servers) == 0 {
		out.Error = "no DNS servers configured"
		return out
	}
	res := ResolverFor(req.Servers)
	ips := req.IPs
	if len(ips) > 100 {
		ips = ips[:100]
	}
	var mu sync.Mutex
	var wg sync.WaitGroup
	sem := make(chan struct{}, 8)
	for _, ip := range ips {
		if net.ParseIP(ip) == nil {
			continue
		}
		wg.Add(1)
		sem <- struct{}{}
		go func(ip string) {
			defer wg.Done()
			defer func() { <-sem }()
			cctx, cancel := context.WithTimeout(ctx, 3*time.Second)
			defer cancel()
			names, err := res.LookupAddr(cctx, ip)
			if err != nil || len(names) == 0 {
				return
			}
			for i := range names {
				names[i] = strings.TrimSuffix(names[i], ".")
			}
			mu.Lock()
			out.Names[ip] = names
			mu.Unlock()
		}(ip)
	}
	wg.Wait()
	return out
}
