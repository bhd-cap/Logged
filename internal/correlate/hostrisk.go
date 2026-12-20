package correlate

import (
	"context"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/bhd-cap/logged/internal/meta"
	"github.com/bhd-cap/logged/internal/schema"
)

// Host-risk points added to an incident's score. A known-exploited CVE on a
// host under attack is the strongest signal that the attack can succeed.
const (
	riskKEV      = 15
	riskCritical = 6
	riskHigh     = 3
	riskExposed  = 4
	riskHostMax  = 20 // per host
	riskTotalMax = 20 // per incident
)

// RiskIndex answers "what do we know is vulnerable on these hosts?" from the
// tenant's findings, cached per tenant so correlation stays fast.
type RiskIndex struct {
	Meta *meta.Meta
	TTL  time.Duration

	mu      sync.Mutex
	tenants map[string]*tenantRisk
}

type tenantRisk struct {
	built  time.Time
	byIP   map[string]*meta.HostRisk
	byHost map[string]*meta.HostRisk
	cves   map[*meta.HostRisk]map[string]bool // every open/accepted CVE on the asset
}

var cveRe = regexp.MustCompile(`(?i)\bCVE-\d{4}-\d{4,7}\b`)

// CVEsIn extracts CVE ids from free text (alert titles, signatures).
func CVEsIn(texts ...string) []string {
	var out []string
	for _, t := range texts {
		for _, m := range cveRe.FindAllString(t, -1) {
			out = appendUniq(out, strings.ToUpper(m))
		}
	}
	return out
}

// NewRiskIndex caches each tenant's findings for five minutes; scans and
// status changes invalidate it immediately.
func NewRiskIndex(m *meta.Meta) *RiskIndex {
	return &RiskIndex{Meta: m, TTL: 5 * time.Minute, tenants: map[string]*tenantRisk{}}
}

// Invalidate drops a tenant's cached view (after a scan or a status change).
func (r *RiskIndex) Invalidate(tenant string) {
	r.mu.Lock()
	delete(r.tenants, tenant)
	r.mu.Unlock()
}

func hostKeys(h string) []string {
	h = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(h), "."))
	if h == "" {
		return nil
	}
	if i := strings.IndexByte(h, '.'); i > 0 && !isIPish(h) {
		return []string{h, h[:i]}
	}
	return []string{h}
}

func isIPish(s string) bool {
	return strings.Count(s, ".") == 3 && strings.IndexFunc(s, func(r rune) bool { return (r < '0' || r > '9') && r != '.' }) < 0
}

func (r *RiskIndex) load(ctx context.Context, tenant string) (*tenantRisk, error) {
	r.mu.Lock()
	if t, ok := r.tenants[tenant]; ok && time.Since(t.built) < r.TTL {
		r.mu.Unlock()
		return t, nil
	}
	r.mu.Unlock()
	vs, err := r.Meta.ListVulnerabilities(ctx, meta.TenantScope(tenant), "", 200000)
	if err != nil {
		return nil, err
	}
	t := &tenantRisk{built: time.Now(), byIP: map[string]*meta.HostRisk{}, byHost: map[string]*meta.HostRisk{}, cves: map[*meta.HostRisk]map[string]bool{}}
	kevCVSS := map[*meta.HostRisk]map[string]float64{}
	for i := range vs {
		v := &vs[i]
		if v.Status != "open" && v.Status != "accepted" {
			continue
		}
		// one record per asset: by IP when known, else by host name
		var hr *meta.HostRisk
		if v.AssetIP != "" {
			hr = t.byIP[v.AssetIP] // an address is its own asset, even if a name repeats
		} else {
			for _, k := range hostKeys(v.AssetHost) {
				if hr = t.byHost[k]; hr != nil {
					break
				}
			}
		}
		if hr == nil {
			hr = &meta.HostRisk{}
		}
		if hr.IP == "" {
			hr.IP = v.AssetIP
		}
		if hr.Host == "" {
			hr.Host = v.AssetHost
		}
		if hr.IP != "" {
			t.byIP[hr.IP] = hr
		}
		for _, k := range hostKeys(hr.Host) {
			if _, taken := t.byHost[k]; !taken {
				t.byHost[k] = hr
			}
		}
		if v.CVE != "" {
			if t.cves[hr] == nil {
				t.cves[hr] = map[string]bool{}
			}
			t.cves[hr][strings.ToUpper(v.CVE)] = true
		}
		counted := false
		switch {
		case v.KEV && v.CVE != "":
			if kevCVSS[hr] == nil {
				kevCVSS[hr] = map[string]float64{}
			}
			kevCVSS[hr][v.CVE] = max(kevCVSS[hr][v.CVE], v.CVSS)
			counted = true
		case v.Severity >= schema.SevCritical:
			hr.Critical++
			counted = true
		case v.Severity == schema.SevHigh:
			hr.High++
			counted = true
		}
		if strings.HasPrefix(v.Check, "lg-exposed-") || strings.Contains(v.Title, "from the internet") {
			hr.Exposed = appendUniq(hr.Exposed, v.Title)
			counted = true
		}
		if counted && v.Status == "accepted" {
			hr.Accepted++
		}
	}
	for hr, cves := range kevCVSS {
		ids := make([]string, 0, len(cves))
		for id := range cves {
			ids = append(ids, id)
		}
		sort.Slice(ids, func(i, j int) bool {
			if cves[ids[i]] != cves[ids[j]] {
				return cves[ids[i]] > cves[ids[j]]
			}
			return ids[i] < ids[j]
		})
		if len(ids) > 5 {
			ids = ids[:5]
		}
		hr.KEV = ids
	}
	for _, hr := range t.byIP {
		hr.Points = hostPoints(hr)
	}
	for _, hr := range t.byHost {
		hr.Points = hostPoints(hr)
	}
	r.mu.Lock()
	r.tenants[tenant] = t
	r.mu.Unlock()
	return t, nil
}

func hostPoints(hr *meta.HostRisk) int {
	if len(hr.Targeted) > 0 {
		return riskHostMax // the attack aims at a weakness this host has
	}
	p := 0
	if len(hr.KEV) > 0 {
		p += riskKEV
	}
	if hr.Critical > 0 {
		p += riskCritical
	}
	if hr.High > 0 {
		p += riskHigh
	}
	if len(hr.Exposed) > 0 {
		p += riskExposed
	}
	return min(p, riskHostMax)
}

// For returns the vulnerable hosts among an incident's IP and host entities,
// riskiest first, marking CVEs the incident's alerts name that are open on the
// host. Hosts without relevant findings are left out.
func (r *RiskIndex) For(ctx context.Context, tenant string, ents map[string][]string, cves []string) ([]meta.HostRisk, error) {
	t, err := r.load(ctx, tenant)
	if err != nil {
		return nil, err
	}
	seen := map[*meta.HostRisk]bool{}
	var out []meta.HostRisk
	add := func(hr *meta.HostRisk) {
		if hr == nil || seen[hr] {
			return
		}
		seen[hr] = true
		c := *hr
		c.KEV = append([]string(nil), hr.KEV...)
		c.Exposed = append([]string(nil), hr.Exposed...)
		for _, id := range cves {
			if t.cves[hr][id] {
				c.Targeted = append(c.Targeted, id)
			}
		}
		c.Points = hostPoints(&c)
		if c.Points > 0 {
			out = append(out, c)
		}
	}
	for _, ip := range ents["ip"] {
		add(t.byIP[ip])
	}
	for _, h := range ents["host"] {
		for _, k := range hostKeys(h) {
			if hr := t.byHost[k]; hr != nil {
				add(hr)
				break
			}
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Points > out[j].Points })
	if len(out) > 10 {
		out = out[:10]
	}
	return out, nil
}

// riskPoints is the incident's total host-risk contribution.
func riskPoints(hrs []meta.HostRisk) int {
	p := 0
	for _, h := range hrs {
		p += h.Points
	}
	return min(p, riskTotalMax)
}

func hostLabel(h meta.HostRisk) string {
	switch {
	case h.Host != "" && h.IP != "":
		return fmt.Sprintf("%s (%s)", h.Host, h.IP)
	case h.Host != "":
		return h.Host
	}
	return h.IP
}

// riskSentence describes the worst host for summaries and the timeline.
func riskSentence(hrs []meta.HostRisk) string {
	if len(hrs) == 0 {
		return ""
	}
	h := hrs[0]
	if len(h.Targeted) > 0 {
		s := fmt.Sprintf("The attack targets %s, which is open on %s", strings.Join(h.Targeted[:min(2, len(h.Targeted))], " and "), hostLabel(h))
		if len(hrs) > 1 {
			s += fmt.Sprintf(" (%d more vulnerable hosts involved)", len(hrs)-1)
		}
		return s + "."
	}
	var what string
	switch {
	case len(h.KEV) > 0:
		what = "known-exploited " + strings.Join(h.KEV[:min(2, len(h.KEV))], ", ")
		if len(h.KEV) > 2 {
			what += fmt.Sprintf(" and %d more", len(h.KEV)-2)
		}
	case h.Critical > 0:
		what = fmt.Sprintf("%d critical vulnerabilit%s", h.Critical, map[bool]string{true: "y", false: "ies"}[h.Critical == 1])
	case len(h.Exposed) > 0:
		what = strings.ToLower(h.Exposed[0][:1]) + h.Exposed[0][1:]
	default:
		what = fmt.Sprintf("%d high-severity vulnerabilit%s", h.High, map[bool]string{true: "y", false: "ies"}[h.High == 1])
	}
	s := fmt.Sprintf("Vulnerable host: %s has %s", hostLabel(h), what)
	if len(hrs) > 1 {
		s += fmt.Sprintf(" (%d more vulnerable hosts involved)", len(hrs)-1)
	}
	return s + "."
}

func sameRisk(a, b []meta.HostRisk) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i].IP != b[i].IP || a[i].Host != b[i].Host || a[i].Points != b[i].Points || strings.Join(a[i].KEV, ",") != strings.Join(b[i].KEV, ",") ||
			strings.Join(a[i].Targeted, ",") != strings.Join(b[i].Targeted, ",") ||
			a[i].Critical != b[i].Critical || a[i].High != b[i].High || len(a[i].Exposed) != len(b[i].Exposed) || a[i].Accepted != b[i].Accepted {
			return false
		}
	}
	return true
}

// RefreshHostRisk re-scores the tenant's open incidents after its findings
// changed (a scan finished, a finding was accepted or fixed).
func (c *Correlator) RefreshHostRisk(ctx context.Context, tenant string) (int, error) {
	if c.Risk == nil {
		return 0, nil
	}
	c.Risk.Invalidate(tenant)
	c.mu.Lock()
	defer c.mu.Unlock()
	open, err := c.Meta.ListIncidents(ctx, meta.TenantScope(tenant), meta.IncidentFilter{
		Status: []string{meta.IncidentOpen, meta.IncidentInvestigating, meta.IncidentContained}, Limit: 1000})
	if err != nil {
		return 0, err
	}
	changed := 0
	for i := range open {
		in := &open[i]
		hr, err := c.Risk.For(ctx, tenant, in.Entities, in.CVEs)
		if err != nil {
			return changed, err
		}
		if sameRisk(in.HostRisk, hr) {
			continue
		}
		prevSev, prevPts := in.Severity, riskPoints(in.HostRisk)
		in.HostRisk = hr
		rescore(in, nil, baseSeverity(in))
		if pts := riskPoints(hr); pts != prevPts {
			text := "Host risk cleared: the vulnerable hosts in this incident no longer have open findings."
			if len(hr) > 0 {
				text = fmt.Sprintf("%s Score %+d from host risk.", riskSentence(hr), pts-prevPts)
			}
			in.Timeline = append(in.Timeline, meta.TimelineEntry{At: time.Now().UTC(), Kind: "risk", Text: text})
		}
		if err := c.Meta.PutIncident(ctx, in); err != nil {
			return changed, err
		}
		changed++
		if in.Severity > prevSev {
			c.emit(Notice{Kind: EvIncidentUpdated, Incident: in})
		}
	}
	return changed, nil
}
