package detect

import (
	"testing"
	"time"

	"github.com/bhd-cap/logged/internal/meta"
	"github.com/bhd-cap/logged/internal/schema"
)

func mustRule(t *testing.T, src string) *Rule {
	t.Helper()
	r, err := Parse([]byte(src))
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestParseAllowValue(t *testing.T) {
	for in, want := range map[string]string{
		"10.0.0.5": "10.0.0.5", " 10.0.0.5 ": "10.0.0.5", "10.0.0.5/32": "10.0.0.5", "10.1.2.3/16": "10.1.0.0/16",
		"::ffff:10.0.0.5": "10.0.0.5", "2001:db8::1/64": "2001:db8::/64", "::ffff:10.1.0.0/112": "10.1.0.0/16",
	} {
		if got, _, ok := ParseAllowValue(in); !ok || got != want {
			t.Errorf("%q: got %q %v, want %q", in, got, ok, want)
		}
	}
	for _, bad := range []string{"", "scanner", "10.0.0.0/33", "1.2.3.4/x", "10.0.0.1-10.0.0.9"} {
		if _, _, ok := ParseAllowValue(bad); ok {
			t.Errorf("%q should not parse", bad)
		}
	}
}

func TestAllowlistSuppresses(t *testing.T) {
	now := time.Now()
	e := NewEngine()
	e.SetRules([]*Rule{
		mustRule(t, "id: r-scan\nname: Port probe\nseverity: medium\ndetection:\n  s:\n    action: deny\n  condition: s\n"),
		mustRule(t, "id: r-other\nname: Any deny\nseverity: low\ndetection:\n  s:\n    action: deny\n  condition: s\n"),
		mustRule(t, "id: r-thr\nname: Many failures\nseverity: high\ndetection:\n  s:\n    outcome: failure\n  condition: s\nthreshold: {group_by: [user], count: 3, window: 10m}\n"),
	})
	e.SetIntel(NewIntelSet([]meta.Indicator{{Type: "ip", Value: "203.0.113.66", Source: "Feed", Severity: 4}}))
	e.SetAllowlist(NewAllowlist([]meta.AllowEntry{
		{ID: "scanner", TenantID: "acme", Value: "10.0.9.0/24", Name: "Qualys", Side: meta.AllowSource, Rules: []string{"r-scan"}},
		{ID: "cdn", TenantID: "", Value: "203.0.113.66", Name: "CDN listed by mistake", Rules: []string{AllowIntel}},
		{ID: "vpn", TenantID: "acme", Value: "198.51.100.7", Name: "Office VPN"},
		{ID: "old", TenantID: "acme", Value: "10.0.8.8", Name: "Expired", ExpiresAt: now.Add(-time.Hour)},
	}, now))
	ids := func(ds []Detection) map[string]bool {
		m := map[string]bool{}
		for _, d := range ds {
			m[d.RuleID] = true
		}
		return m
	}
	// source in the scanner's range: only the named rule is suppressed
	got := ids(e.Process(&schema.Event{TenantID: "acme", Timestamp: now, Category: "network", SrcIP: "10.0.9.20", DstIP: "10.0.0.1", Action: "deny"}))
	if got["r-scan"] || !got["r-other"] {
		t.Fatalf("rule-scoped entry: %v", got)
	}
	// the scanner as a destination: the entry is for its source side only
	if got = ids(e.Process(&schema.Event{TenantID: "acme", Timestamp: now, Category: "network", SrcIP: "10.0.0.1", DstIP: "10.0.9.20", Action: "deny"})); !got["r-scan"] {
		t.Fatalf("side: %v", got)
	}
	// another client: the entry is acme's
	if got = ids(e.Process(&schema.Event{TenantID: "globex", Timestamp: now, Category: "network", SrcIP: "10.0.9.20", Action: "deny"})); !got["r-scan"] {
		t.Fatalf("other client: %v", got)
	}
	// "intel" covers threat-intel matches, for every client
	if got = ids(e.Process(&schema.Event{TenantID: "globex", Timestamp: now, Category: "network", SrcIP: "10.0.0.1", DstIP: "203.0.113.66", Action: "allow"})); got["intel-ip"] {
		t.Fatalf("intel entry: %v", got)
	}
	// expired entries do nothing
	if got = ids(e.Process(&schema.Event{TenantID: "acme", Timestamp: now, Category: "network", SrcIP: "10.0.8.8", Action: "deny"})); !got["r-scan"] || !got["r-other"] {
		t.Fatalf("expired: %v", got)
	}
	// allowlisted events don't count towards a threshold
	for i := range 5 {
		e.Process(&schema.Event{TenantID: "acme", Timestamp: now.Add(time.Duration(i) * time.Second), Category: "authentication", SrcIP: "198.51.100.7", User: "jdoe", Outcome: "failure"})
	}
	var fired bool
	for i := range 2 {
		fired = fired || ids(e.Process(&schema.Event{TenantID: "acme", Timestamp: now.Add(time.Duration(10+i) * time.Second), Category: "authentication", SrcIP: "192.0.2.1", User: "jdoe", Outcome: "failure"}))["r-thr"]
	}
	if fired {
		t.Fatal("allowlisted failures counted towards the threshold")
	}
	if got = ids(e.Process(&schema.Event{TenantID: "acme", Timestamp: now.Add(20 * time.Second), Category: "authentication", SrcIP: "192.0.2.1", User: "jdoe", Outcome: "failure"})); !got["r-thr"] {
		t.Fatalf("three other failures should fire: %v", got)
	}
	// a security tool's alert is never suppressed
	v := schema.Event{ID: "x", TenantID: "acme", Timestamp: now, Category: schema.CatAlert, SourceType: "sentinelone", Vendor: "SentinelOne",
		Severity: schema.SevCritical, Signature: "Ransomware", Host: "vpn-gw", SrcIP: "198.51.100.7", Attrs: map[string]string{"alert_id": "1"}}
	if got = ids(e.Process(&v)); !got["vendor-sentinelone"] {
		t.Fatalf("vendor alert suppressed: %v", got)
	}
	hits := e.TakeAllowHits()
	if hits["scanner"].Count != 1 || hits["cdn"].Count != 1 || hits["vpn"].Count < 5 || hits["old"].Count != 0 || hits["scanner"].Last.IsZero() {
		t.Fatalf("hits: %+v", hits)
	}
	if len(e.TakeAllowHits()) != 0 {
		t.Fatal("hits reset after take")
	}
	if e.Stats.Suppressed.Load() == 0 {
		t.Fatal("suppressed stat")
	}
	// lookups for the IP details panel
	if es := e.Allowlist().ForIP("10.0.9.200", "acme", now); len(es) != 1 || es[0].Name != "Qualys" {
		t.Fatalf("ForIP: %+v", es)
	}
	if es := e.Allowlist().ForIP("10.0.9.200", "globex", now); len(es) != 0 {
		t.Fatalf("ForIP other client: %+v", es)
	}
	if m := e.Allowlist().Match(&schema.Event{TenantID: "acme", DstIP: "203.0.113.66"}, "intel-domain", now); m == nil || m.ID != "cdn" {
		t.Fatalf("Match: %+v", m)
	}
}
