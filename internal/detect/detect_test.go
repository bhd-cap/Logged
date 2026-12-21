package detect

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/bhd-cap/logged/internal/meta"
	"github.com/bhd-cap/logged/internal/parse"
	"github.com/bhd-cap/logged/internal/schema"
	"github.com/bhd-cap/logged/internal/store"
)

var t0 = time.Date(2026, 12, 18, 9, 0, 0, 0, time.UTC)

func engine(t *testing.T) *Engine {
	t.Helper()
	rules, err := LoadBuiltin()
	if err != nil {
		t.Fatal(err)
	}
	if len(rules) < 30 {
		t.Fatalf("expected >=30 built-in rules, got %d", len(rules))
	}
	e := NewEngine()
	e.SetRules(rules)
	return e
}

func ids(ds []Detection) []string {
	var out []string
	for _, d := range ds {
		out = append(out, d.RuleID)
	}
	return out
}

func has(ds []Detection, id string) *Detection {
	for i := range ds {
		if ds[i].RuleID == id {
			return &ds[i]
		}
	}
	return nil
}

func TestBuiltinRulesCompile(t *testing.T) {
	rules := engine(t).Rules()
	for _, r := range rules {
		if r.Severity == 0 || r.Name == "" {
			t.Errorf("%s: bad metadata", r.ID)
		}
		if len(r.Tactics) == 0 {
			t.Errorf("%s: missing ATT&CK tactic", r.ID)
		}
	}
}

func TestSigmaCompatibility(t *testing.T) {
	src := `
title: Whoami Execution
id: sigma-whoami
status: test
level: medium
tags: [attack.discovery, attack.t1033]
logsource: {category: process_creation, product: windows}
detection:
  selection_img:
    - Image|endswith: '\whoami.exe'
    - OriginalFileName: 'whoami.exe'
  selection_cli:
    CommandLine|contains|all: ['/all', '/priv']
  filter_system:
    User|contains: ['AUTHORI', 'AUTORI']
  condition: 1 of selection_* and not filter_system
`
	r, err := Parse([]byte(src))
	if err != nil {
		t.Fatal(err)
	}
	if r.Severity != schema.SevMedium || r.Tactics[0] != "discovery" || r.Techniques[0] != "T1033" || r.Category != schema.CatEndpoint {
		t.Fatalf("%+v %v %v", r.Severity, r.Tactics, r.Techniques)
	}
	ev := &schema.Event{Category: schema.CatEndpoint, SourceType: "windows", Process: `C:\Windows\System32\whoami.exe`, User: "CORP\\bob"}
	if !r.Filter.Match(ev) {
		t.Fatal("should match image")
	}
	ev.User = "NT AUTHORITY\\SYSTEM"
	if r.Filter.Match(ev) {
		t.Fatal("filter should exclude SYSTEM")
	}
	ev2 := &schema.Event{Category: schema.CatEndpoint, SourceType: "windows", Process: "x.exe", CommandLine: "whoami /ALL /priv", User: "bob"}
	if !r.Filter.Match(ev2) {
		t.Fatal("should match |contains|all")
	}
	ev2.CommandLine = "whoami /all"
	if r.Filter.Match(ev2) {
		t.Fatal("|all requires both")
	}
}

func TestBadRules(t *testing.T) {
	for _, src := range []string{
		`name: x`,
		`id: a
name: b
detection: {sel: {a: 1}, condition: nope}`,
		`id: a
name: b
type: threshold
detection: {sel: {a: 1}}`,
		`id: a
name: b
severity: extreme
detection: {sel: {a: 1}}`,
		`id: a
name: b
detection: {sel: {a|bogus: 1}}`,
	} {
		if _, err := Parse([]byte(src)); err == nil {
			t.Errorf("expected error for %q", src)
		}
	}
}

func TestBruteForceThenSuccess(t *testing.T) {
	e := engine(t)
	p := parse.New()
	var all []Detection
	for i := 0; i < 25; i++ {
		raw := fmt.Sprintf(`<38>Dec 18 09:00:%02d web01 sshd[1]: Failed password for root from 203.0.113.9 port %d ssh2`, i, 40000+i)
		ev := p.Parse(schema.RawEvent{ReceivedAt: t0.Add(time.Duration(i) * time.Second), Raw: raw})
		ev.TenantID = "acme"
		all = append(all, e.Process(&ev)...)
	}
	ev := p.Parse(schema.RawEvent{ReceivedAt: t0.Add(30 * time.Second), Raw: `<38>Dec 18 09:00:30 web01 sshd[1]: Accepted password for root from 203.0.113.9 port 40100 ssh2`})
	ev.TenantID = "acme"
	all = append(all, e.Process(&ev)...)
	if has(all, "bh-auth-001") == nil {
		t.Fatalf("brute force not detected: %v", ids(all))
	}
	seq := has(all, "bh-auth-003")
	if seq == nil {
		t.Fatalf("sequence not detected: %v", ids(all))
	}
	if seq.Title != "Account root logged in after repeated failures" || seq.Severity != schema.SevHigh {
		t.Fatalf("title %q", seq.Title)
	}
	if !strings.Contains(strings.Join(seq.Entities["ip"], ","), "203.0.113.9") || seq.Entities["user"][0] != "root" {
		t.Fatalf("entities %v", seq.Entities)
	}
	if has(all, "bh-auth-005") == nil {
		t.Fatalf("privileged external login not detected: %v", ids(all))
	}
}

func TestPortScanAndTenantIsolation(t *testing.T) {
	e := engine(t)
	var all []Detection
	for i := 0; i < 30; i++ {
		for _, tenant := range []string{"acme", "globex"} {
			// each tenant only sends 15 ports; neither should trip the 25-port threshold
			if i >= 15 {
				continue
			}
			ev := schema.Event{ID: schema.NewID(), TenantID: tenant, Timestamp: t0.Add(time.Duration(i) * time.Second), Category: "network",
				SrcIP: "198.51.100.1", DstIP: "10.0.0.5", DstPort: uint16(1000 + i), Action: "deny"}
			ev.ComputeDirection()
			all = append(all, e.Process(&ev)...)
		}
	}
	if has(all, "bh-net-001") != nil {
		t.Fatal("state leaked across tenants")
	}
	for i := 0; i < 30; i++ {
		ev := schema.Event{ID: schema.NewID(), TenantID: "acme", Timestamp: t0.Add(time.Minute + time.Duration(i)*time.Second), Category: "network",
			SrcIP: "198.51.100.2", DstIP: "10.0.0.5", DstPort: uint16(2000 + i), Action: "deny"}
		ev.ComputeDirection()
		all = append(all, e.Process(&ev)...)
	}
	d := has(all, "bh-net-001")
	if d == nil || d.TenantID != "acme" || !strings.Contains(d.Title, "25 ports") {
		t.Fatalf("scan: %+v", d)
	}
}

func TestBeaconing(t *testing.T) {
	e := engine(t)
	var all []Detection
	for i := 0; i < 20; i++ {
		jitter := time.Duration(i%3) * time.Second
		ev := schema.Event{TenantID: "acme", Timestamp: t0.Add(time.Duration(i)*60*time.Second + jitter), Category: "network",
			SrcIP: "10.0.0.20", DstIP: "203.0.113.77", DstPort: 443, Action: "allow", BytesOut: 300}
		ev.ComputeDirection()
		all = append(all, e.Process(&ev)...)
	}
	d := has(all, "ndr-beaconing")
	if d == nil || d.Source != "ndr" {
		t.Fatalf("beacon: %v", ids(all))
	}
	// irregular traffic must not trigger
	e2 := engine(t)
	all = nil
	gaps := []int{5, 300, 12, 900, 45, 2, 600, 30, 1200, 7, 400, 60, 15, 800}
	ts := t0
	for _, g := range gaps {
		ts = ts.Add(time.Duration(g) * time.Second)
		ev := schema.Event{TenantID: "acme", Timestamp: ts, Category: "network", SrcIP: "10.0.0.21", DstIP: "203.0.113.78", DstPort: 443, Action: "allow"}
		ev.ComputeDirection()
		all = append(all, e2.Process(&ev)...)
	}
	if has(all, "ndr-beaconing") != nil {
		t.Fatal("irregular traffic flagged as beacon")
	}
}

func TestExfilAndTravel(t *testing.T) {
	e := engine(t)
	var all []Detection
	// 4 quiet hours to build a baseline, then a big upload
	for h := 0; h < 4; h++ {
		ev := schema.Event{TenantID: "acme", Timestamp: t0.Add(time.Duration(h) * time.Hour), Category: "network", SrcIP: "10.0.0.30", DstIP: "203.0.113.5", DstPort: 443, BytesOut: 50 << 20}
		ev.ComputeDirection()
		all = append(all, e.Process(&ev)...)
	}
	for i := 0; i < 12; i++ {
		ev := schema.Event{TenantID: "acme", Timestamp: t0.Add(4*time.Hour + time.Duration(i)*time.Minute), Category: "network", SrcIP: "10.0.0.30", DstIP: "198.51.100.200", DstPort: 443, BytesOut: 600 << 20}
		ev.ComputeDirection()
		all = append(all, e.Process(&ev)...)
	}
	if has(all, "ndr-exfil-volume") == nil {
		t.Fatalf("exfil: %v", ids(all))
	}
	a := schema.Event{TenantID: "acme", Timestamp: t0, Category: "authentication", Outcome: "success", User: "jdoe@acme.com", SrcIP: "203.0.113.10",
		SrcCountry: "US", Attrs: map[string]string{"geo_lat": "40.71", "geo_lon": "-74.0"}}
	b := schema.Event{TenantID: "acme", Timestamp: t0.Add(40 * time.Minute), Category: "authentication", Outcome: "success", User: "JDOE", SrcIP: "198.51.100.10",
		SrcCountry: "RO", Attrs: map[string]string{"geo_lat": "44.43", "geo_lon": "26.10"}}
	all = append(e.Process(&a), e.Process(&b)...)
	d := has(all, "ueba-impossible-travel")
	if d == nil || d.Severity != schema.SevHigh {
		t.Fatalf("travel: %v", ids(all))
	}
}

func TestIntelAndVendor(t *testing.T) {
	e := engine(t)
	e.SetIntel(NewIntelSet([]meta.Indicator{
		{Type: "ip", Value: "203.0.113.66", Source: "CISA", Severity: 5},
		{Type: "domain", Value: "evil.example", Source: "OTX"},
		{Type: "cidr", Value: "192.0.2.0/24", TenantID: "globex"},
	}))
	ev := schema.Event{TenantID: "acme", Timestamp: t0, Category: "dns", SrcIP: "10.0.0.5", Domain: "a.b.EVIL.example"}
	if d := has(e.Process(&ev), "intel-domain"); d == nil {
		t.Fatal("parent domain intel match")
	}
	ev = schema.Event{TenantID: "acme", Timestamp: t0, Category: "network", SrcIP: "10.0.0.5", DstIP: "192.0.2.9", Action: "allow"}
	if has(e.Process(&ev), "intel-cidr") != nil {
		t.Fatal("tenant-scoped indicator matched another tenant")
	}
	ev.TenantID = "globex"
	if has(e.Process(&ev), "intel-cidr") == nil {
		t.Fatal("tenant cidr indicator should match")
	}
	v := schema.Event{ID: "x", TenantID: "acme", Timestamp: t0, Category: schema.CatAlert, SourceType: "sentinelone", Vendor: "SentinelOne",
		Severity: schema.SevCritical, Signature: "Ransomware.Lockbit", Host: "ws-12", Attrs: map[string]string{"alert_id": "999", "mitigation_status": "not_mitigated"}}
	ds := e.Process(&v)
	if d := has(ds, "vendor-sentinelone"); d == nil || d.Title != "Ransomware.Lockbit on ws-12" || d.GroupKey != "vendor-sentinelone|999" {
		t.Fatalf("vendor: %+v", ds)
	}
	if has(ds, "bh-ven-001") == nil {
		t.Fatal("unmitigated threat rule")
	}
}

func TestDNSTunnelingViaFeatures(t *testing.T) {
	e := engine(t)
	var all []Detection
	for i := 0; i < 35; i++ {
		q := fmt.Sprintf("%s.tunnel.example", randLabel(i))
		base, ml, ent := DNSFeatures(q)
		ev := schema.Event{TenantID: "acme", Timestamp: t0.Add(time.Duration(i) * time.Second), Category: "dns", SrcIP: "10.0.0.40", Domain: q,
			Attrs: map[string]string{"dns_base_domain": base, "dns_label_len": fmt.Sprint(ml), "dns_entropy": fmt.Sprintf("%.2f", ent)}}
		all = append(all, e.Process(&ev)...)
	}
	if d := has(all, "bh-net-008"); d == nil || !strings.Contains(d.Title, "tunnel.example") {
		t.Fatalf("dns tunneling: %v", ids(all))
	}
	if b, _, _ := DNSFeatures("www.bbc.co.uk"); b != "bbc.co.uk" {
		t.Fatal(b)
	}
}

func randLabel(i int) string {
	const alpha = "abcdefghijklmnopqrstuvwxyz0123456789"
	var b strings.Builder
	x := uint32(i*2654435761 + 12345)
	for j := 0; j < 40; j++ {
		x ^= x << 13
		x ^= x >> 17
		x ^= x << 5
		b.WriteByte(alpha[x%uint32(len(alpha))])
	}
	return b.String()
}

func TestScheduledRule(t *testing.T) {
	e := engine(t)
	st := store.NewMemory(10000)
	now := time.Now().UTC()
	var evs []schema.Event
	for i := 0; i < 12; i++ {
		ev := schema.Event{ID: schema.NewID(), TenantID: "acme", Timestamp: now.Add(-10 * time.Minute), Category: "network",
			SrcIP: fmt.Sprintf("10.0.0.%d", i+1), DstIP: "203.0.113.250", DstPort: 443, Action: "deny"}
		ev.ComputeDirection()
		evs = append(evs, ev)
	}
	_ = st.Insert(context.Background(), evs)
	ds := e.RunScheduled(context.Background(), st, now, true)
	d := has(ds, "bh-net-012")
	if d == nil || d.TenantID != "acme" || d.Title != "12 internal hosts blocked reaching 203.0.113.250" {
		t.Fatalf("scheduled: %+v", ds)
	}
	// Not due again immediately
	if ds := e.RunScheduled(context.Background(), st, now.Add(time.Minute), false); has(ds, "bh-net-012") != nil {
		t.Fatal("ran again before interval")
	}
}

func BenchmarkEngineProcess(b *testing.B) {
	rules, _ := LoadBuiltin()
	e := NewEngine()
	e.SetRules(rules)
	ev := schema.Event{TenantID: "acme", Timestamp: t0, Category: "network", SrcIP: "10.0.0.1", DstIP: "203.0.113.5", DstPort: 443, Action: "allow", BytesOut: 1000}
	ev.ComputeDirection()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		ev.Timestamp = t0.Add(time.Duration(i) * time.Millisecond)
		ev.DstPort = uint16(i % 60000)
		e.Process(&ev)
	}
}

func TestIntelAndCVETags(t *testing.T) {
	s := NewIntelSet([]meta.Indicator{
		{Type: "cidr", Value: "203.0.113.64/28", Source: "Feed A", Severity: schema.SevMedium, Threat: "Scanner"},
		{Type: "ip", Value: "203.0.113.66", Source: "Feed B", Severity: schema.SevCritical, Threat: "Cobalt Strike"},
		{Type: "domain", Value: "evil.example", Source: "Feed C", Severity: schema.SevHigh, TenantID: "other"},
	})
	ev := &schema.Event{TenantID: "acme", SrcIP: "10.0.0.5", DstIP: "203.0.113.66", Domain: "a.evil.example"}
	s.Tag(ev)
	if ev.Attrs["intel_threat"] != "Cobalt Strike" || ev.Attrs["intel_source"] != "Feed B" || ev.Attrs["intel_value"] != "203.0.113.66" || ev.Attrs["intel_severity"] != "5" {
		t.Fatalf("worst match wins: %v", ev.Attrs)
	}
	clean := &schema.Event{TenantID: "acme", DstIP: "198.51.100.1", Domain: "evil.example"} // that domain is another client's
	s.Tag(clean)
	if clean.Attrs != nil {
		t.Fatalf("no match, no tags: %v", clean.Attrs)
	}
	var nilSet *IntelSet
	nilSet.Tag(clean)

	ips := &schema.Event{Signature: "Apache Log4j RCE (cve-2021-44228)", Message: "also CVE-2021-45046 and CVE-2021-44228"}
	TagCVEs(ips)
	if ips.Attrs["cve"] != "CVE-2021-44228,CVE-2021-45046" {
		t.Fatalf("cves: %q", ips.Attrs["cve"])
	}
	// a rule can match on the tags
	r, err := Parse([]byte("id: t1\nname: C2 by threat\nseverity: high\ndetection:\n  sel:\n    attrs.intel_threat|contains: cobalt\n    attrs.cve|contains: CVE-2021-44228\n  condition: sel\n"))
	if err != nil {
		t.Fatal(err)
	}
	ev.Attrs["cve"] = "CVE-2021-44228"
	if !r.Filter.Match(ev) {
		t.Fatal("rule on intel and CVE tags should match")
	}
}
