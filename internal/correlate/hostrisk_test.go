package correlate

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/bhd-cap/logged/internal/meta"
	"github.com/bhd-cap/logged/internal/schema"
)

func vuln(ip, host, cve, check string, sev uint8, kev bool, status string) *meta.Vulnerability {
	return &meta.Vulnerability{TenantID: "acme", AssetIP: ip, AssetHost: host, CVE: cve, Check: check, Title: firstOr(check, cve),
		Severity: sev, KEV: kev, CVSS: map[bool]float64{true: 9.8, false: 7.5}[kev], Scanner: "logged", Status: status}
}

func firstOr(a, b string) string {
	if a != "" && a != "cve" {
		return a
	}
	return b
}

func put(t *testing.T, m *meta.Meta, vs ...*meta.Vulnerability) {
	t.Helper()
	for _, v := range vs {
		st := v.Status
		if _, err := m.UpsertScanFinding(context.Background(), v); err != nil {
			t.Fatal(err)
		}
		if st != "" && st != "open" { // UpsertScanFinding opens new findings; set the wanted status
			v.Status = st
			if err := m.PutVulnerability(context.Background(), v); err != nil {
				t.Fatal(err)
			}
		}
	}
}

func TestHostRiskRaisesScoreAndExplainsIt(t *testing.T) {
	c, _ := setup()
	ctx := context.Background()
	put(t, c.Meta,
		vuln("10.0.0.5", "web01.acme.local", "CVE-2021-41773", "cve", schema.SevHigh, true, "open"),
		vuln("10.0.0.5", "web01.acme.local", "CVE-2021-42013", "cve", schema.SevCritical, true, "open"),
		vuln("10.0.0.5", "web01.acme.local", "", "lg-redis-noauth", schema.SevCritical, false, "accepted"),
		vuln("10.0.0.5", "web01.acme.local", "CVE-2019-0001", "cve", schema.SevHigh, false, "fixed"), // fixed: ignored
		vuln("10.0.0.9", "db01", "CVE-2020-0001", "cve", schema.SevHigh, false, "open"),
	)
	t0 := time.Now().UTC()
	// matched by short host name, case-insensitive
	_, in, err := c.Handle(ctx, det("r-exec", schema.SevHigh, t0, "sentinelone", map[string][]string{"host": {"WEB01"}}, "execution"))
	if err != nil || in == nil {
		t.Fatalf("incident: %v", err)
	}
	if len(in.HostRisk) != 1 {
		t.Fatalf("host risk: %+v", in.HostRisk)
	}
	hr := in.HostRisk[0]
	if hr.IP != "10.0.0.5" || strings.Join(hr.KEV, ",") != "CVE-2021-41773,CVE-2021-42013" && strings.Join(hr.KEV, ",") != "CVE-2021-42013,CVE-2021-41773" ||
		hr.Critical != 1 || hr.Accepted != 1 || hr.Points != riskHostMax { // 15 + 6, capped at 20
		t.Fatalf("host risk record: %+v", hr)
	}
	// high base 65 + 20 risk = 85 → escalated to critical
	if in.Score != 85 || in.Severity != schema.SevCritical {
		t.Fatalf("score %d severity %d", in.Score, in.Severity)
	}
	if !strings.Contains(in.Summary, "Vulnerable host: web01.acme.local (10.0.0.5) has known-exploited CVE-") {
		t.Fatalf("summary: %s", in.Summary)
	}
	if in.Title != "r-exec title" {
		t.Fatalf("title should still follow the alert: %q", in.Title)
	}
	var risk []meta.TimelineEntry
	for _, e := range in.Timeline {
		if e.Kind == "risk" {
			risk = append(risk, e)
		}
	}
	if len(risk) != 1 || !strings.Contains(risk[0].Text, "Score +20") {
		t.Fatalf("timeline: %+v", in.Timeline)
	}

	// an incident on a host without findings is unchanged
	_, in2, _ := c.Handle(ctx, det("r-exec2", schema.SevHigh, t0, "sentinelone", map[string][]string{"host": {"ws-77"}, "ip": {"10.0.0.77"}}, "execution"))
	if in2 == nil || len(in2.HostRisk) != 0 || in2.Score != 65 {
		t.Fatalf("unrelated incident: %+v", in2)
	}
}

func TestRefreshHostRiskAfterScan(t *testing.T) {
	c, notices := setup()
	ctx := context.Background()
	t0 := time.Now().UTC()
	_, in, _ := c.Handle(ctx, det("r-beacon", schema.SevHigh, t0, "netflow", map[string][]string{"host": {"ws-12"}, "ip": {"10.0.0.12"}}, "command-and-control"))
	if in == nil || in.Score != 65 || len(in.HostRisk) != 0 {
		t.Fatalf("incident before scan: %+v", in)
	}
	// a scan later finds a known-exploited CVE on that address
	put(t, c.Meta, vuln("10.0.0.12", "", "CVE-2024-3400", "cve", schema.SevCritical, true, "open"))
	before := len(*notices)
	n, err := c.RefreshHostRisk(ctx, "acme")
	if err != nil || n != 1 {
		t.Fatalf("refresh: %d %v", n, err)
	}
	got, _ := c.Meta.GetIncident(ctx, meta.TenantScope("acme"), in.ID)
	if got.Score != 80 || len(got.HostRisk) != 1 || got.HostRisk[0].KEV[0] != "CVE-2024-3400" || got.Title != in.Title {
		t.Fatalf("after refresh: score %d %+v %q", got.Score, got.HostRisk, got.Title)
	}
	if got.Timeline[len(got.Timeline)-1].Kind != "risk" {
		t.Fatalf("timeline: %+v", got.Timeline)
	}
	if len(*notices) != before {
		t.Fatal("score change without a severity change should not notify")
	}
	// refreshing again changes nothing
	if n, _ := c.RefreshHostRisk(ctx, "acme"); n != 0 {
		t.Fatalf("second refresh changed %d incidents", n)
	}
	// fixing the finding removes the risk and the points
	vs, _ := c.Meta.ListVulnerabilities(ctx, meta.TenantScope("acme"), "open", 10)
	vs[0].Status = "fixed"
	_ = c.Meta.PutVulnerability(ctx, &vs[0])
	if n, _ := c.RefreshHostRisk(ctx, "acme"); n != 1 {
		t.Fatal("refresh after fix")
	}
	got, _ = c.Meta.GetIncident(ctx, meta.TenantScope("acme"), in.ID)
	if got.Score != 65 || len(got.HostRisk) != 0 || !strings.Contains(got.Timeline[len(got.Timeline)-1].Text, "cleared") {
		t.Fatalf("after fix: %d %+v", got.Score, got.HostRisk)
	}
	// resolved incidents are left alone
	put(t, c.Meta, vuln("10.0.0.12", "", "CVE-2024-3401", "cve", schema.SevCritical, true, "open"))
	got.Status = meta.IncidentResolved
	_ = c.Meta.PutIncident(ctx, got)
	if n, _ := c.RefreshHostRisk(ctx, "acme"); n != 0 {
		t.Fatal("resolved incident was re-scored")
	}
}

func TestRiskPointsCapped(t *testing.T) {
	hrs := []meta.HostRisk{{Points: 20}, {Points: 20}, {Points: 9}}
	if riskPoints(hrs) != riskTotalMax {
		t.Fatal("cap")
	}
	hr := &meta.HostRisk{KEV: []string{"CVE-1"}, Critical: 3, High: 2, Exposed: []string{"RDP is reachable from the internet"}}
	if hostPoints(hr) != riskHostMax {
		t.Fatalf("host cap: %d", hostPoints(hr))
	}
}

// A severity raised by the score must not become the next rescore's base.
func TestScoreDoesNotRatchet(t *testing.T) {
	in := &meta.Incident{BaseSeverity: schema.SevMedium, Tactics: []string{"initial-access", "execution", "persistence", "credential-access"},
		Sources: []string{"windows", "sentinelone", "entra_id"}, AlertIDs: []string{"a", "b", "c"}}
	rescore(in, nil, schema.SevMedium)
	first, sev := in.Score, in.Severity
	if sev != schema.SevHigh { // 45 + 15 + 8 + 1 = 69 → high
		t.Fatalf("expected escalation to high, got %d (score %d)", sev, first)
	}
	for i := 0; i < 3; i++ {
		rescore(in, nil, schema.SevMedium)
	}
	if in.Score != first || in.Severity != sev {
		t.Fatalf("score drifted: %d → %d, severity %d", first, in.Score, in.Severity)
	}
	// an analyst's severity stands through rescoring
	in.SeverityOverride, in.Severity = schema.SevLow, schema.SevLow
	in.HostRisk = []meta.HostRisk{{IP: "10.0.0.1", KEV: []string{"CVE-1"}, Points: 15}}
	rescore(in, nil, schema.SevMedium)
	if in.Severity != schema.SevLow || in.Score != first+15 {
		t.Fatalf("override: severity %d score %d", in.Severity, in.Score)
	}
}

// An attack naming a CVE that is open on the targeted host gets the full weight.
func TestTargetedCVE(t *testing.T) {
	c, _ := setup()
	ctx := context.Background()
	put(t, c.Meta, vuln("10.10.1.40", "rb-pacs01", "CVE-2021-44228", "cve", schema.SevMedium, false, "open"))
	d := det("ids-sig", schema.SevMedium, time.Now().UTC(), "suricata", map[string][]string{"ip": {"10.10.1.40", "203.0.113.45"}, "host": {"10.10.1.40"}}, "initial-access")
	d.Title = "IDS: Apache Log4j Remote Code Execution (cve-2021-44228)"
	d.Severity = schema.SevHigh
	_, in, err := c.Handle(ctx, d)
	if err != nil || in == nil {
		t.Fatalf("incident: %v", err)
	}
	if strings.Join(in.CVEs, ",") != "CVE-2021-44228" || len(in.HostRisk) != 1 || strings.Join(in.HostRisk[0].Targeted, ",") != "CVE-2021-44228" ||
		in.HostRisk[0].Points != riskHostMax {
		t.Fatalf("targeting: cves %v risk %+v", in.CVEs, in.HostRisk)
	}
	if !strings.Contains(in.Summary, "The attack targets CVE-2021-44228, which is open on rb-pacs01 (10.10.1.40)") {
		t.Fatalf("summary: %s", in.Summary)
	}
	// a medium finding alone (not targeted) would add nothing
	if hostPoints(&meta.HostRisk{}) != 0 {
		t.Fatal("empty host should add nothing")
	}
}
