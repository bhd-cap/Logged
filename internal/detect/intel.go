package detect

import (
	"net"
	"net/url"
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
func (s *IntelSet) Match(ev *schema.Event) []Detection {
	if s == nil || s.count == 0 {
		return nil
	}
	type hit struct {
		field, value string
		ind          *meta.Indicator
	}
	var hits []hit
	for _, f := range []struct{ name, val string }{{"src_ip", ev.SrcIP}, {"dst_ip", ev.DstIP}} {
		if f.val == "" || schema.IsPrivateIP(f.val) {
			continue
		}
		if ind := s.lookup("ip", f.val, ev.TenantID); ind != nil {
			hits = append(hits, hit{f.name, f.val, ind})
			continue
		}
		if len(s.cidrs) > 0 {
			if ip := net.ParseIP(f.val); ip != nil {
				for _, c := range s.cidrs {
					if (c.ind.TenantID == "" || c.ind.TenantID == ev.TenantID) && c.net.Contains(ip) {
						ind := c.ind
						hits = append(hits, hit{f.name, f.val, &ind})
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
				hits = append(hits, hit{"domain", d, ind})
				break
			}
		}
	}
	if u := strings.TrimSuffix(strings.ToLower(ev.URL), "/"); u != "" {
		if ind := s.lookup("url", u, ev.TenantID); ind != nil {
			hits = append(hits, hit{"url", u, ind})
		} else if pu, err := url.Parse(u); err == nil && pu.Hostname() != "" && ev.Domain == "" {
			if ind := s.lookup("domain", pu.Hostname(), ev.TenantID); ind != nil {
				hits = append(hits, hit{"domain", pu.Hostname(), ind})
			}
		}
	}
	if h := strings.ToLower(ev.FileHash); h != "" {
		if ind := s.lookup("hash", h, ev.TenantID); ind != nil {
			hits = append(hits, hit{"file_hash", h, ind})
		}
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

// intelLabel names the threat and where the indicator came from.
func intelLabel(i *meta.Indicator) string {
	src := firstNonEmpty(i.Source, "intel")
	if i.Threat != "" && !strings.EqualFold(i.Threat, src) {
		return i.Threat + ", " + src
	}
	return src
}
