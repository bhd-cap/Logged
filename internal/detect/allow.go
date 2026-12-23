package detect

import (
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/bhd-cap/logged/internal/meta"
	"github.com/bhd-cap/logged/internal/schema"
)

// Allowlist holds known-good addresses and ranges: vulnerability scanners,
// backup servers, pentest hosts, partners. Logged's own detections (rules,
// analytics and threat-intel matches) are suppressed for events whose source
// or destination is on it. Alerts from security tools (SentinelOne,
// CrowdStrike, Huntress, Defender…) are never suppressed. It's immutable:
// SetAllowlist swaps in a new one.
type Allowlist struct {
	byTenant map[string]*allowSet // "" = every client
	count    int
}

type allowSet struct {
	exact map[netip.Addr][]*allowEntry
	nets  []*allowEntry
}

type allowEntry struct {
	e      meta.AllowEntry
	prefix netip.Prefix
	rules  map[string]bool // empty = every detection
}

// Rule ids an entry can name besides rule ids: "intel" covers every
// threat-intel match (intel-ip, intel-domain…).
const AllowIntel = "intel"

// AllowRuleChoices are the detections that aren't YAML rules, by id.
var AllowRuleChoices = map[string]string{
	AllowIntel:               "Threat intel matches",
	"ndr-beaconing":          "Periodic beaconing (C2 heartbeat)",
	"ndr-exfil-volume":       "Outbound data volume anomaly",
	"ueba-impossible-travel": "Impossible travel",
}

// ParseAllowValue returns an address or range in canonical form (an address
// without a prefix length, or a masked range) and its prefix.
func ParseAllowValue(v string) (string, netip.Prefix, bool) {
	v = strings.TrimSpace(v)
	if a, err := netip.ParseAddr(v); err == nil {
		a = a.Unmap()
		return a.String(), netip.PrefixFrom(a, a.BitLen()), true
	}
	p, err := netip.ParsePrefix(v)
	if err != nil {
		return "", netip.Prefix{}, false
	}
	p = p.Masked()
	if p.Addr().Is4In6() {
		if p.Bits() < 96 {
			return "", netip.Prefix{}, false
		}
		p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96).Masked()
	}
	if p.IsSingleIP() {
		return p.Addr().String(), p, true
	}
	return p.String(), p, true
}

// NewAllowlist builds the lookup. Expired entries and unparsable values are
// left out.
func NewAllowlist(entries []meta.AllowEntry, now time.Time) *Allowlist {
	a := &Allowlist{byTenant: map[string]*allowSet{}}
	for _, e := range entries {
		if !e.ExpiresAt.IsZero() && !e.ExpiresAt.After(now) {
			continue
		}
		_, p, ok := ParseAllowValue(e.Value)
		if !ok {
			continue
		}
		ae := &allowEntry{e: e, prefix: p}
		if len(e.Rules) > 0 {
			ae.rules = map[string]bool{}
			for _, r := range e.Rules {
				ae.rules[r] = true
			}
		}
		set := a.byTenant[e.TenantID]
		if set == nil {
			set = &allowSet{exact: map[netip.Addr][]*allowEntry{}}
			a.byTenant[e.TenantID] = set
		}
		if p.IsSingleIP() {
			set.exact[p.Addr()] = append(set.exact[p.Addr()], ae)
		} else {
			set.nets = append(set.nets, ae)
		}
		a.count++
	}
	return a
}

// Len is the number of active entries.
func (a *Allowlist) Len() int {
	if a == nil {
		return 0
	}
	return a.count
}

func (s *allowSet) find(ip netip.Addr, out []*allowEntry) []*allowEntry {
	out = append(out, s.exact[ip]...)
	for _, e := range s.nets {
		if e.prefix.Contains(ip) {
			out = append(out, e)
		}
	}
	return out
}

// candidates are the live entries that match an event's addresses, for its
// client, on the side each entry asks for.
func (a *Allowlist) candidates(ev *schema.Event, now time.Time) []*allowEntry {
	if a == nil || a.count == 0 || (ev.SrcIP == "" && ev.DstIP == "") {
		return nil
	}
	var out []*allowEntry
	for _, side := range []struct {
		val, name string
	}{{ev.SrcIP, meta.AllowSource}, {ev.DstIP, meta.AllowDestination}} {
		ip, err := netip.ParseAddr(side.val)
		if err != nil {
			continue
		}
		ip = ip.Unmap()
		var found []*allowEntry
		for _, t := range []string{"", ev.TenantID} {
			if s := a.byTenant[t]; s != nil {
				found = s.find(ip, found)
			}
			if ev.TenantID == "" {
				break
			}
		}
		for _, e := range found {
			if (e.e.Side == "" || e.e.Side == meta.AllowEither || e.e.Side == side.name) && (e.e.ExpiresAt.IsZero() || e.e.ExpiresAt.After(now)) {
				out = append(out, e)
			}
		}
	}
	return out
}

func allowedFor(cands []*allowEntry, ruleID string) *allowEntry {
	for _, e := range cands {
		if e.rules == nil || e.rules[ruleID] || (e.rules[AllowIntel] && strings.HasPrefix(ruleID, "intel-")) {
			return e
		}
	}
	return nil
}

// Match returns the entry that suppresses this rule for this event, or nil.
func (a *Allowlist) Match(ev *schema.Event, ruleID string, now time.Time) *meta.AllowEntry {
	if e := allowedFor(a.candidates(ev, now), ruleID); e != nil {
		c := e.e
		return &c
	}
	return nil
}

// ForIP lists the live entries covering an address for a client, whatever
// their side and rules ("" client: entries for every client only).
func (a *Allowlist) ForIP(ip, tenant string, now time.Time) []meta.AllowEntry {
	if a == nil {
		return nil
	}
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return nil
	}
	addr = addr.Unmap()
	var found []*allowEntry
	for _, t := range []string{"", tenant} {
		if s := a.byTenant[t]; s != nil {
			found = s.find(addr, found)
		}
		if tenant == "" {
			break
		}
	}
	var out []meta.AllowEntry
	for _, e := range found {
		if e.e.ExpiresAt.IsZero() || e.e.ExpiresAt.After(now) {
			out = append(out, e.e)
		}
	}
	return out
}

// AllowHit is how often an entry suppressed a detection.
type AllowHit struct {
	Count int64
	Last  time.Time
}

type allowCounter struct {
	n    atomic.Int64
	last atomic.Int64 // unix ms
}

type allowHits struct{ m sync.Map } // entry id -> *allowCounter

func (h *allowHits) add(id string, at time.Time) {
	v, ok := h.m.Load(id)
	if !ok {
		v, _ = h.m.LoadOrStore(id, &allowCounter{})
	}
	c := v.(*allowCounter)
	c.n.Add(1)
	c.last.Store(at.UnixMilli())
}

// take returns the counts since the last call and resets them.
func (h *allowHits) take() map[string]AllowHit {
	out := map[string]AllowHit{}
	h.m.Range(func(k, v any) bool {
		c := v.(*allowCounter)
		if n := c.n.Swap(0); n > 0 {
			out[k.(string)] = AllowHit{Count: n, Last: time.UnixMilli(c.last.Load()).UTC()}
		}
		return true
	})
	return out
}
