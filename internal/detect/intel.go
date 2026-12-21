package detect

import (
	"net"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/bhd-cap/logged/internal/meta"
	"github.com/bhd-cap/logged/internal/schema"
)

// IntelSet is an immutable, fast lookup over indicators.
type IntelSet struct {
	exact map[string][]meta.Indicator // "type|value" -> indicators (global and per tenant)
	cidrs []cidrIOC
	count int
}

type cidrIOC struct {
	net *net.IPNet
	ind meta.Indicator
}

// NewIntelSet indexes indicators (expired ones are skipped).
func NewIntelSet(inds []meta.Indicator) *IntelSet {
	s := &IntelSet{exact: map[string][]meta.Indicator{}}
	now := time.Now()
	for _, i := range inds {
		if !i.ExpiresAt.IsZero() && now.After(i.ExpiresAt) {
			continue
		}
		v := strings.ToLower(strings.TrimSpace(i.Value))
		switch i.Type {
		case "cidr":
			if _, n, err := net.ParseCIDR(v); err == nil {
				s.cidrs = append(s.cidrs, cidrIOC{n, i})
				s.count++
			}
			continue
		case "url":
			v = strings.TrimSuffix(v, "/")
		case "domain":
			v = strings.TrimSuffix(v, ".")
		}
		s.exact[i.Type+"|"+v] = append(s.exact[i.Type+"|"+v], i)
		s.count++
	}
	return s
}

// Len returns the number of indexed indicators.
func (s *IntelSet) Len() int { return s.count }

// Scopes reports which clients an active indicator applies to ("" = all).
// With a threat, only indicators filed under that threat count.
func (s *IntelSet) Scopes(typ, v string, threat ...string) []string {
	if s == nil {
		return nil
	}
	v = strings.ToLower(strings.TrimSpace(v))
	var out []string
	if typ == "cidr" {
		for _, c := range s.cidrs {
			if strings.EqualFold(c.ind.Value, v) && sameThreat(c.ind, threat) {
				out = append(out, c.ind.TenantID)
			}
		}
		return out
	}
	switch typ {
	case "url":
		v = strings.TrimSuffix(v, "/")
	case "domain":
		v = strings.TrimSuffix(v, ".")
	}
	for _, i := range s.exact[typ+"|"+v] {
		if sameThreat(i, threat) {
			out = append(out, i.TenantID)
		}
	}
	return out
}

func sameThreat(i meta.Indicator, threat []string) bool {
	return len(threat) == 0 || strings.EqualFold(i.Threat, threat[0])
}

func (s *IntelSet) lookup(typ, v, tenant string) *meta.Indicator {
	for _, i := range s.exact[typ+"|"+v] {
		if i.TenantID == "" || i.TenantID == tenant {
			ii := i
			return &ii
		}
	}
	return nil
}

// Match checks event observables against indicators.
// intelHit is one observable of an event found on an indicator list.
type intelHit struct {
	field, value string
	ind          *meta.Indicator
}

func (s *IntelSet) Match(ev *schema.Event) []Detection {
	hits := s.hits(ev)
	if len(hits) == 0 {
		return nil
	}
	var out []Detection
	for _, h := range hits {
		sev := h.ind.Severity
		if sev == 0 {
			sev = schema.SevHigh
		}
		// A blocked connection to a bad IP is less urgent than an allowed one.
		if ev.Action == "deny" && sev > schema.SevMedium {
			sev--
		}
		d := Detection{
			TenantID: ev.TenantID, RuleID: "intel-" + h.ind.Type, RuleName: "Threat intelligence match",
			Title:       "Threat intel match: " + h.value + " (" + intelLabel(h.ind) + ")",
			Description: firstNonEmpty(h.ind.Description, "Observable matched a threat intelligence indicator.") + " Field: " + h.field + ".",
			Severity:    sev, Source: "intel", Tactics: []string{"command-and-control"}, Time: ev.Timestamp,
			Entities: map[string][]string{}, Dedup: 6 * time.Hour, Events: []schema.Event{evidenceCopy(ev)},
			GroupKey: "intel|" + h.value + "|" + ev.SrcIP + "|" + ev.Host,
		}
		addEntity(d.Entities, map[string]string{"src_ip": "ip", "dst_ip": "ip", "domain": "domain", "url": "domain", "file_hash": "hash"}[h.field], h.value)
		for k, vs := range ev.Entities() {
			for _, v := range vs {
				if k == "ip" && !schema.IsPrivateIP(v) && v != h.value {
					continue // other public IPs (org edge, CDNs) are not useful links
				}
				addEntity(d.Entities, k, v)
			}
		}
		out = append(out, d)
	}
	return out
}

func (s *IntelSet) hits(ev *schema.Event) []intelHit {
	if s == nil || s.count == 0 {
		return nil
	}
	var hits []intelHit
	for _, f := range []struct{ name, val string }{{"src_ip", ev.SrcIP}, {"dst_ip", ev.DstIP}} {
		if f.val == "" || schema.IsPrivateIP(f.val) {
			continue
		}
		if ind := s.lookup("ip", f.val, ev.TenantID); ind != nil {
			hits = append(hits, intelHit{f.name, f.val, ind})
			continue
		}
		if len(s.cidrs) > 0 {
			if ip := net.ParseIP(f.val); ip != nil {
				for _, c := range s.cidrs {
					if (c.ind.TenantID == "" || c.ind.TenantID == ev.TenantID) && c.net.Contains(ip) {
						ind := c.ind
						hits = append(hits, intelHit{f.name, f.val, &ind})
						break
					}
				}
			}
		}
	}
	if d := strings.TrimSuffix(strings.ToLower(ev.Domain), "."); d != "" {
		// check the domain and each parent (evil.example matches a.b.evil.example)
		for cur := d; strings.Contains(cur, "."); cur = cur[strings.IndexByte(cur, '.')+1:] {
			if ind := s.lookup("domain", cur, ev.TenantID); ind != nil {
				hits = append(hits, intelHit{"domain", d, ind})
				break
			}
		}
	}
	if u := strings.TrimSuffix(strings.ToLower(ev.URL), "/"); u != "" {
		if ind := s.lookup("url", u, ev.TenantID); ind != nil {
			hits = append(hits, intelHit{"url", u, ind})
		} else if pu, err := url.Parse(u); err == nil && pu.Hostname() != "" && ev.Domain == "" {
			if ind := s.lookup("domain", pu.Hostname(), ev.TenantID); ind != nil {
				hits = append(hits, intelHit{"domain", pu.Hostname(), ind})
			}
		}
	}
	if h := strings.ToLower(ev.FileHash); h != "" {
		if ind := s.lookup("hash", h, ev.TenantID); ind != nil {
			hits = append(hits, intelHit{"file_hash", h, ind})
		}
	}
	return hits
}

// Tag records on the event what it matched, so rules, search and backtests
// can use it: attrs.intel_threat, intel_source, intel_type, intel_value and
// intel_severity (the worst match).
func (s *IntelSet) Tag(ev *schema.Event) {
	var best *intelHit
	for _, h := range s.hits(ev) {
		if best == nil || h.ind.Severity > best.ind.Severity {
			best = &h
		}
	}
	if best == nil {
		return
	}
	ev.SetAttr("intel_threat", firstNonEmpty(best.ind.Threat, best.ind.Description, "known bad"))
	ev.SetAttr("intel_source", best.ind.Source)
	ev.SetAttr("intel_type", best.ind.Type)
	ev.SetAttr("intel_value", best.value)
	ev.SetAttr("intel_severity", strconv.Itoa(int(best.ind.Severity)))
}

// cveRe finds CVE ids in signatures and messages.
var cveRe = regexp.MustCompile(`(?i)\bCVE-\d{4}-\d{4,7}\b`)

// TagCVEs records the CVE ids an event names (an IPS signature, an EDR
// detection) as attrs.cve, comma-separated, so rules can match on them.
func TagCVEs(ev *schema.Event) {
	if ev.Attrs["cve"] != "" {
		return
	}
	seen := map[string]bool{}
	var ids []string
	for _, t := range []string{ev.Signature, ev.RuleName, ev.Message} {
		for _, m := range cveRe.FindAllString(t, 8) {
			m = strings.ToUpper(m)
			if !seen[m] {
				seen[m] = true
				ids = append(ids, m)
			}
		}
	}
	ev.SetAttr("cve", strings.Join(ids, ","))
}

// intelLabel names the threat and where the indicator came from.
func intelLabel(i *meta.Indicator) string {
	src := firstNonEmpty(i.Source, "intel")
	if i.Threat != "" && !strings.EqualFold(i.Threat, src) {
		return i.Threat + ", " + src
	}
	return src
}

// LookupIP returns the indicator that matches an address for a client
// (exact address or a listed range), or nil.
func (s *IntelSet) LookupIP(ip, tenant string) *meta.Indicator {
	if s == nil {
		return nil
	}
	if ind := s.lookup("ip", strings.ToLower(ip), tenant); ind != nil {
		return ind
	}
	if p := net.ParseIP(ip); p != nil {
		for _, c := range s.cidrs {
			if (c.ind.TenantID == "" || c.ind.TenantID == tenant) && c.net.Contains(p) {
				ind := c.ind
				return &ind
			}
		}
	}
	return nil
}
