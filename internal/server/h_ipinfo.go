package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/bhd-cap/logged/internal/detect"
	"github.com/bhd-cap/logged/internal/enrich"
	"github.com/bhd-cap/logged/internal/meta"
	"github.com/bhd-cap/logged/internal/query"
	"github.com/bhd-cap/logged/internal/store"
)

// IP details: everything an analyst would otherwise look up by hand for an
// address in an incident. Public addresses get their registered owner
// (RDAP), the kind of network it is, the public reverse-DNS name, location
// and threat intel; internal ones get the name the client's own DNS servers
// give them (asked through the client's collector) and what the
// vulnerability scanner knows about the host. Both get their recent
// activity and the incidents they appear in.

// ipEnricher holds the lookups and their caches.
type ipEnricher struct {
	rdap *enrich.RDAP
	ptr  *enrich.PTR

	mu       sync.Mutex
	internal map[string]cachedNames // tenant|ip -> names from the client's DNS
}

type cachedNames struct {
	names []string
	at    time.Time
	ttl   time.Duration
}

func newIPEnricher() *ipEnricher {
	return &ipEnricher{rdap: enrich.NewRDAP(), ptr: enrich.NewPTR(), internal: map[string]cachedNames{}}
}

// IPDetail is the answer for one address.
type IPDetail struct {
	IP         string                 `json:"ip"`
	Private    bool                   `json:"private"`
	Names      []string               `json:"names,omitempty"`
	NameSource string                 `json:"name_source,omitempty"` // client DNS, public DNS, scanner
	Owner      *enrich.Owner          `json:"owner,omitempty"`
	Network    *enrich.Classification `json:"network,omitempty"`
	Country    string                 `json:"country,omitempty"`
	City       string                 `json:"city,omitempty"`
	Intel      *meta.Indicator        `json:"intel,omitempty"`
	// Allowlist entries covering the address: its detections are suppressed.
	Allowlist []meta.AllowEntry `json:"allowlist,omitempty"`
	Asset     *ipAsset          `json:"asset,omitempty"`
	Activity  *ipActivity       `json:"activity,omitempty"`
	Incidents []ipIncident      `json:"incidents"`
	// Notes are plain-language observations, most important first.
	Notes  []ipNote `json:"notes"`
	Errors []string `json:"errors,omitempty"`
}

type ipNote struct {
	Level string `json:"level"` // bad, warn, info, good
	Text  string `json:"text"`
}

type ipAsset struct {
	ID       string         `json:"id"`
	Hostname string         `json:"hostname,omitempty"`
	OS       string         `json:"os,omitempty"`
	Ports    []string       `json:"ports,omitempty"` // 443/tcp https
	Findings map[string]int `json:"findings,omitempty"`
	KEV      bool           `json:"kev,omitempty"`
	LastSeen time.Time      `json:"last_seen,omitzero"`
}

type ipActivity struct {
	Days      int              `json:"days"`
	Events    int64            `json:"events"`
	FirstSeen time.Time        `json:"first_seen,omitzero"`
	LastSeen  time.Time        `json:"last_seen,omitzero"`
	Actions   map[string]int64 `json:"actions,omitempty"` // allow, block, deny, alert…
	BytesOut  int64            `json:"bytes_out,omitempty"`
	BytesIn   int64            `json:"bytes_in,omitempty"`
	Ports     []map[string]any `json:"ports,omitempty"`
	Hosts     []map[string]any `json:"hosts,omitempty"` // internal hosts that talked to it
	Users     []map[string]any `json:"users,omitempty"`
	Query     string           `json:"query"`
}

type ipIncident struct {
	ID       string    `json:"id"`
	TenantID string    `json:"tenant_id"`
	Number   int       `json:"number"`
	Title    string    `json:"title"`
	Severity uint8     `json:"severity"`
	Status   string    `json:"status"`
	LastSeen time.Time `json:"last_seen"`
}

const (
	ipDetailMax     = 30 // addresses per request
	ipActivityMax   = 15 // addresses that also get activity
	ipActivityDays  = 30
	internalNameTTL = time.Hour
	internalMissTTL = 10 * time.Minute
)

// POST /api/v1/tenants/{tenant}/ip-details {"ips": [...]}
func (s *Server) ipDetails(w http.ResponseWriter, r *http.Request, rc *reqCtx) error {
	var body struct {
		IPs []string `json:"ips"`
		// ExcludeIncident leaves out the incident the addresses came from.
		ExcludeIncident string `json:"exclude_incident"`
	}
	if err := decode(r, &body); err != nil {
		return err
	}
	ips, err := cleanIPs(body.IPs)
	if err != nil {
		return err
	}
	out := s.lookupIPs(r.Context(), rc, ips, body.ExcludeIncident)
	writeJSON(w, 200, map[string]any{"ips": out})
	return nil
}

// GET /api/v1/tenants/{tenant}/ip/{ip}
func (s *Server) ipDetail(w http.ResponseWriter, r *http.Request, rc *reqCtx) error {
	ips, err := cleanIPs([]string{r.PathValue("ip")})
	if err != nil {
		return err
	}
	writeJSON(w, 200, s.lookupIPs(r.Context(), rc, ips, r.URL.Query().Get("exclude_incident"))[0])
	return nil
}

func cleanIPs(in []string) ([]string, error) {
	if len(in) == 0 {
		return nil, errf(400, "give at least one IP address")
	}
	if len(in) > ipDetailMax {
		return nil, errf(400, "at most %d addresses at a time", ipDetailMax)
	}
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		a, err := netip.ParseAddr(strings.TrimSpace(s))
		if err != nil {
			return nil, errf(400, "%q is not an IP address", s)
		}
		v := a.Unmap().String()
		if !seen[v] {
			seen[v] = true
			out = append(out, v)
		}
	}
	return out, nil
}

// lookupIPs gathers the details for each address, in parallel, within a
// time budget: a slow registry or DNS server leaves a gap, not a hang.
func (s *Server) lookupIPs(parent context.Context, rc *reqCtx, ips []string, excludeIncident string) []*IPDetail {
	ctx, cancel := context.WithTimeout(parent, 10*time.Second)
	defer cancel()
	tenant := rc.Tenant
	if tenant == "all" {
		tenant = ""
	}
	out := make([]*IPDetail, len(ips))
	var priv []string
	for i, ip := range ips {
		out[i] = &IPDetail{IP: ip, Private: enrich.Private(ip), Incidents: []ipIncident{}, Notes: []ipNote{}}
		if out[i].Private {
			priv = append(priv, ip)
		}
	}

	var wg sync.WaitGroup
	var mu sync.Mutex
	fail := func(d *IPDetail, what string, err error) {
		mu.Lock()
		d.Errors = append(d.Errors, what+": "+err.Error())
		mu.Unlock()
	}

	// internal names: one round trip to the client's collector for all of them
	if len(priv) > 0 && tenant != "" {
		wg.Add(1)
		go func() {
			defer wg.Done()
			names, err := s.internalNames(ctx, tenant, priv)
			for _, d := range out {
				if !d.Private {
					continue
				}
				if err != nil {
					fail(d, "client DNS", err)
					continue
				}
				if n := names[d.IP]; len(n) > 0 {
					mu.Lock()
					d.Names, d.NameSource = n, "client DNS"
					mu.Unlock()
				}
			}
		}()
	}
	// owners and public names
	sem := make(chan struct{}, 8)
	for _, d := range out {
		if d.Private {
			continue
		}
		wg.Add(1)
		go func(d *IPDetail) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			o, err := s.ownerOf(ctx, d.IP)
			if err != nil {
				fail(d, "owner lookup", err)
			}
			names := s.publicNames(ctx, d.IP)
			mu.Lock()
			if o != nil {
				d.Owner = o
				if c := enrich.Classify(o); c.Kind != "" {
					d.Network = &c
				}
			}
			if len(names) > 0 {
				d.Names, d.NameSource = names, "public DNS"
			}
			mu.Unlock()
		}(d)
	}
	// activity for the first few
	for i, d := range out {
		if i >= ipActivityMax {
			break
		}
		wg.Add(1)
		go func(d *IPDetail) {
			defer wg.Done()
			a, err := s.ipActivityOf(ctx, rc, d.IP)
			mu.Lock()
			if err != nil {
				d.Errors = append(d.Errors, "activity: "+err.Error())
			} else {
				d.Activity = a
			}
			mu.Unlock()
		}(d)
	}
	// incidents that name them
	wg.Add(1)
	go func() {
		defer wg.Done()
		inc, err := s.Meta.ListIncidents(ctx, rc.MS, meta.IncidentFilter{From: time.Now().Add(-90 * 24 * time.Hour), Limit: 1000})
		if err != nil {
			return
		}
		mu.Lock()
		defer mu.Unlock()
		for _, d := range out {
			for _, in := range inc {
				if in.ID == excludeIncident {
					continue
				}
				for _, v := range in.Entities["ip"] {
					if v == d.IP {
						d.Incidents = append(d.Incidents, ipIncident{ID: in.ID, TenantID: in.TenantID, Number: in.Number, Title: in.Title,
							Severity: in.Severity, Status: in.Status, LastSeen: in.LastSeen})
						break
					}
				}
				if len(d.Incidents) >= 10 {
					break
				}
			}
		}
	}()

	// the quick, local ones
	var intel *detect.IntelSet
	if s.Engine != nil {
		intel = s.Engine.Intel()
	}
	for _, d := range out {
		if s.Pipe != nil {
			if l, ok := s.Pipe.Geo.Lookup(d.IP); ok {
				d.Country, d.City = l.Country, l.City
			} else if s.Pipe.Geo == nil && s.Pipe.GeoFallback != nil && !d.Private {
				d.Country = s.Pipe.GeoFallback(d.IP)
			}
		}
		if ind := intel.LookupIP(d.IP, tenant); ind != nil {
			d.Intel = ind
		}
		if s.Engine != nil {
			d.Allowlist = s.Engine.Allowlist().ForIP(d.IP, tenant, time.Now())
		}
		if d.Private && tenant != "" {
			if a, err := s.Meta.GetAsset(ctx, rc.MS, meta.AssetID(tenant, d.IP)); err == nil {
				d.Asset = assetBrief(a)
			}
		}
	}
	wg.Wait()

	for _, d := range out {
		if d.Asset != nil && len(d.Names) == 0 && d.Asset.Hostname != "" {
			d.Names, d.NameSource = []string{d.Asset.Hostname}, "scanner"
		}
		if d.Owner != nil && d.Country == "" {
			d.Country = d.Owner.Country
		}
		d.Notes = ipNotes(d)
	}
	return out
}

func (s *Server) ownerOf(ctx context.Context, ip string) (*enrich.Owner, error) {
	if s.OwnerHook != nil {
		return s.OwnerHook(ctx, ip)
	}
	return s.ipx.rdap.Lookup(ctx, ip)
}

func (s *Server) publicNames(ctx context.Context, ip string) []string {
	if s.PublicNames != nil {
		return s.PublicNames(ctx, ip)
	}
	return s.ipx.ptr.Lookup(ctx, ip)
}

// internalNames asks the client's DNS servers, through one of its online
// collectors, for the names of internal addresses. Answers are cached.
func (s *Server) internalNames(ctx context.Context, tenant string, ips []string) (map[string][]string, error) {
	if s.InternalNames != nil {
		return s.InternalNames(ctx, tenant, ips), nil
	}
	out := map[string][]string{}
	var ask []string
	now := time.Now()
	s.ipx.mu.Lock()
	for _, ip := range ips {
		if c, ok := s.ipx.internal[tenant+"|"+ip]; ok && now.Sub(c.at) < c.ttl {
			if len(c.names) > 0 {
				out[ip] = c.names
			}
			continue
		}
		ask = append(ask, ip)
	}
	s.ipx.mu.Unlock()
	if len(ask) == 0 {
		return out, nil
	}
	t, err := s.Meta.GetTenant(ctx, meta.AllScope, tenant)
	if err != nil {
		return out, err
	}
	if len(t.DNSServers) == 0 {
		return out, nil // not set up: no error, the scanner's names may still help
	}
	cols, err := s.Meta.ListCollectors(ctx, meta.TenantScope(tenant))
	if err != nil {
		return out, err
	}
	var ids []string
	for _, c := range cols {
		if time.Since(c.LastSeen) < 2*time.Minute {
			ids = append(ids, c.ID)
		}
	}
	if len(ids) == 0 {
		return out, fmt.Errorf("no collector for this client is online to ask its DNS servers")
	}
	dctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	raw, err := s.relay.dispatch(dctx, ids, func(id string) map[string]any {
		return map[string]any{"dns": enrich.DNSRequest{ID: id, Servers: t.DNSServers, IPs: ask}}
	})
	if err == errNoRelay {
		return out, fmt.Errorf("the client's collector isn't connected for lookups yet (it reconnects within a minute of saving DNS servers)")
	}
	if err != nil {
		return out, err
	}
	var res enrich.DNSResult
	if err := json.Unmarshal(raw, &res); err != nil {
		return out, fmt.Errorf("bad answer from the collector")
	}
	s.ipx.mu.Lock()
	if len(s.ipx.internal) > 50000 {
		s.ipx.internal = map[string]cachedNames{}
	}
	for _, ip := range ask {
		n := res.Names[ip]
		ttl := internalNameTTL
		if len(n) == 0 {
			ttl = internalMissTTL
		} else {
			out[ip] = n
		}
		if res.Error == "" {
			s.ipx.internal[tenant+"|"+ip] = cachedNames{names: n, at: now, ttl: ttl}
		}
	}
	s.ipx.mu.Unlock()
	if res.Error != "" {
		return out, fmt.Errorf("%s", res.Error)
	}
	return out, nil
}

func (s *Server) ipActivityOf(ctx context.Context, rc *reqCtx, ip string) (*ipActivity, error) {
	f, err := entityFilter("ip", ip)
	if err != nil {
		return nil, err
	}
	ss := rc.SS
	ss.To = time.Now().UTC()
	ss.From = ss.To.Add(-ipActivityDays * 24 * time.Hour)
	rows, err := s.Store.Aggregate(ctx, store.AggRequest{Scope: ss, Filter: f, By: []string{"action"}, Limit: 20, Aggs: []query.Agg{
		{Func: "count", Alias: "n"}, {Func: "min", Field: "ts", Alias: "first"}, {Func: "max", Field: "ts", Alias: "last"},
		{Func: "sum", Field: "bytes_out", Alias: "out"}, {Func: "sum", Field: "bytes_in", Alias: "in"}}})
	if err != nil {
		return nil, err
	}
	a := &ipActivity{Days: ipActivityDays, Actions: map[string]int64{}, Query: f.String()}
	var first, last float64
	for _, r := range rows {
		n := int64(r.Values["n"])
		a.Events += n
		if k := r.Keys["action"]; k != "" {
			a.Actions[k] += n
		}
		if v := r.Values["first"]; v > 0 && (first == 0 || v < first) {
			first = v
		}
		if v := r.Values["last"]; v > last {
			last = v
		}
		a.BytesOut += int64(r.Values["out"])
		a.BytesIn += int64(r.Values["in"])
	}
	if a.Events == 0 {
		return a, nil
	}
	a.FirstSeen, a.LastSeen = time.UnixMilli(int64(first)).UTC(), time.UnixMilli(int64(last)).UTC()
	top := func(by string) []map[string]any {
		rows, err := s.Store.Aggregate(ctx, store.AggRequest{Scope: ss, Filter: f, By: []string{by}, Limit: 5,
			Aggs: []query.Agg{{Func: "count", Alias: "count"}}, Sort: []query.SortKey{{Field: "count", Desc: true}}})
		if err != nil {
			return nil
		}
		var out []map[string]any
		for _, r := range rows {
			if v := r.Keys[by]; v != "" && v != ip {
				out = append(out, r.Flatten())
			}
		}
		return out
	}
	a.Ports, a.Hosts, a.Users = top("dst_port"), top("host"), top("user")
	return a, nil
}

func assetBrief(a *meta.Asset) *ipAsset {
	b := &ipAsset{ID: a.ID, Hostname: a.Hostname, OS: a.OS, KEV: a.KEV, LastSeen: a.LastSeen, Findings: map[string]int{}}
	for k, v := range a.OpenFindings {
		if v > 0 {
			b.Findings[k] = v
		}
	}
	for _, sv := range a.Services {
		p := fmt.Sprintf("%d/%s", sv.Port, sv.Proto)
		if sv.Name != "" {
			p += " " + sv.Name
		}
		b.Ports = append(b.Ports, p)
	}
	sort.Strings(b.Ports)
	return b
}

// ipNotes turns the details into short observations, the worst first.
func ipNotes(d *IPDetail) []ipNote {
	var n []ipNote
	add := func(level, format string, a ...any) { n = append(n, ipNote{level, fmt.Sprintf(format, a...)}) }
	if d.Intel != nil {
		what := firstNonEmpty(d.Intel.Threat, d.Intel.Description, "a known-bad address")
		add("bad", "On a threat-intel list (%s): %s.", d.Intel.Source, what)
	}
	for _, e := range d.Allowlist {
		what := "Logged's detections for it are suppressed"
		if len(e.Rules) > 0 {
			what = fmt.Sprintf("%d chosen detection%s for it %s suppressed", len(e.Rules), map[bool]string{true: "", false: "s"}[len(e.Rules) == 1], map[bool]string{true: "is", false: "are"}[len(e.Rules) == 1])
		}
		if e.Side == meta.AllowSource || e.Side == meta.AllowDestination {
			what += " when it's the " + e.Side
		}
		until := ""
		if !e.ExpiresAt.IsZero() {
			until = ", until " + e.ExpiresAt.Format("Jan 2, 2006")
		}
		reason := ""
		if e.Reason != "" {
			reason = " (" + e.Reason + ")"
		}
		level := "info"
		if d.Intel != nil && (len(e.Rules) == 0 || contains(e.Rules, detect.AllowIntel)) {
			level = "warn"
			what += ", including its threat-intel matches: check the entry is still right"
		}
		add(level, "On the allowlist as %s%s: %s%s.", e.Name, reason, what, until)
	}
	if d.Network != nil {
		level := "info"
		switch d.Network.Kind {
		case enrich.KindHosting:
			level = "warn"
		case enrich.KindCloud, enrich.KindSaaS, enrich.KindCDN:
			if d.Intel == nil {
				level = "good"
			}
		}
		name := firstNonEmpty(d.Network.Name, ownerName(d.Owner))
		add(level, "%s: %s", name, d.Network.Note)
	} else if d.Owner != nil && !d.Private {
		add("info", "Registered to %s%s.", ownerName(d.Owner), countrySuffix(d.Owner.Country))
	}
	if !d.Private && d.Owner == nil && len(d.Errors) == 0 {
		add("info", "No registration record found.")
	}
	if d.Asset != nil {
		total := 0
		for _, v := range d.Asset.Findings {
			total += v
		}
		switch {
		case d.Asset.KEV:
			add("bad", "This host has a known-exploited vulnerability open (%d open findings).", total)
		case d.Asset.Findings["critical"] > 0 || d.Asset.Findings["high"] > 0:
			add("warn", "This host has %d open vulnerability findings, %d critical or high.", total, d.Asset.Findings["critical"]+d.Asset.Findings["high"])
		case total > 0:
			add("info", "This host has %d open vulnerability findings.", total)
		}
	} else if d.Private && len(d.Names) == 0 {
		add("info", "Not in the scanner's inventory and no internal DNS name: an unmanaged or new device, or the client's DNS servers aren't set.")
	}
	if a := d.Activity; a != nil && a.Events > 0 {
		blocked := a.Actions["block"] + a.Actions["deny"] + a.Actions["drop"]
		allowed := a.Actions["allow"]
		if age := time.Since(a.FirstSeen); age < 48*time.Hour && !d.Private {
			add("warn", "First seen %s ago: new for this client in the last %d days.", roughDuration(age), a.Days)
		}
		if blocked > 0 && allowed > 0 {
			add("warn", "The firewall blocked %d connections but allowed %d.", blocked, allowed)
		} else if blocked > 0 {
			add("good", "Every firewall decision was a block (%d).", blocked)
		}
		if a.BytesOut > 100<<20 && !d.Private {
			add("warn", "%s sent to it in %d days.", humanBytes(a.BytesOut), a.Days)
		}
	}
	for _, in := range d.Incidents {
		if in.Status != "resolved" && in.Status != "closed" {
			add("info", "Also in open incident #%d: %s.", in.Number, in.Title)
			break
		}
	}
	order := map[string]int{"bad": 0, "warn": 1, "info": 2, "good": 3}
	sort.SliceStable(n, func(i, j int) bool { return order[n[i].Level] < order[n[j].Level] })
	if n == nil {
		n = []ipNote{}
	}
	return n
}

func ownerName(o *enrich.Owner) string {
	if o == nil {
		return "unknown"
	}
	return firstNonEmpty(o.Org, o.NetName, o.Handle, "unknown")
}

func countrySuffix(c string) string {
	if c == "" {
		return ""
	}
	return " (" + c + ")"
}

func roughDuration(d time.Duration) string {
	switch {
	case d < time.Hour:
		return fmt.Sprintf("%d minutes", int(d.Minutes()))
	case d < 48*time.Hour:
		return fmt.Sprintf("%d hours", int(d.Hours()))
	default:
		return fmt.Sprintf("%d days", int(d.Hours()/24))
	}
}

func humanBytes(b int64) string {
	const unit = 1024
	if b < unit {
		return fmt.Sprintf("%d B", b)
	}
	div, exp := int64(unit), 0
	for n := b / unit; n >= unit; n /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %cB", float64(b)/float64(div), "KMGTPE"[exp])
}

// ipOwnerHint is a one-line owner description from the cache only (no
// lookups), for the AI incident brief.
func (s *Server) ipOwnerHint(ip string) string {
	if enrich.Private(ip) {
		return ""
	}
	var o *enrich.Owner
	if s.OwnerHook != nil { // demo and tests: answers at once
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		o, _ = s.OwnerHook(ctx, ip)
		cancel()
	} else {
		o, _ = s.ipx.rdap.Cached(ip)
	}
	if o == nil {
		return ""
	}
	h := ownerName(o) + countrySuffix(o.Country)
	if c := enrich.Classify(o); c.Kind != "" {
		h += ", " + c.Kind
	}
	return h
}
