package correlate

import (
	"context"
	"testing"
	"time"

	"github.com/bhd-cap/logged/internal/detect"
	"github.com/bhd-cap/logged/internal/meta"
	"github.com/bhd-cap/logged/internal/schema"
)

func setup() (*Correlator, *[]Notice) {
	m := meta.New(meta.NewMemDocs(), "k")
	_ = m.PutTenant(context.Background(), &meta.Tenant{ID: "acme", Name: "Acme"})
	c := New(m)
	var got []Notice
	c.Notify = func(n Notice) { got = append(got, n) }
	return c, &got
}

func det(rule string, sev uint8, at time.Time, src string, ents map[string][]string, tactics ...string) detect.Detection {
	return detect.Detection{TenantID: "acme", RuleID: rule, RuleName: rule, Title: rule + " title", Severity: sev, Source: src,
		Entities: ents, GroupKey: rule + "|" + ents["host"][0], Time: at, Tactics: tactics,
		Events: []schema.Event{{ID: schema.NewID(), SourceType: src}}}
}

func TestDedupAndIncidentStory(t *testing.T) {
	c, notices := setup()
	ctx := context.Background()
	t0 := time.Now().UTC()
	host := map[string][]string{"host": {"ws-12"}, "user": {"jdoe"}, "ip": {"10.0.0.12"}}

	// Same detection twice → one alert, count 2
	a1, in1, err := c.Handle(ctx, det("r-phish", schema.SevMedium, t0, "harmony_email", map[string][]string{"user": {"jdoe"}, "host": {"mail"}}, "initial-access"))
	if err != nil || in1 != nil {
		t.Fatalf("medium alone should not open incident: %v %v", in1, err)
	}
	a1b, _, _ := c.Handle(ctx, det("r-phish", schema.SevMedium, t0.Add(time.Minute), "harmony_email", map[string][]string{"user": {"jdoe"}, "host": {"mail"}}, "initial-access"))
	if a1b.ID != a1.ID || a1b.Count != 2 {
		t.Fatalf("dedup failed: %s vs %s count %d", a1b.ID, a1.ID, a1b.Count)
	}
	// Second medium alert from a different rule sharing user → multi-signal incident
	a2, in2, err := c.Handle(ctx, det("r-travel", schema.SevMedium, t0.Add(2*time.Minute), "entra_id", map[string][]string{"user": {"jdoe"}, "host": {"x"}}, "credential-access"))
	if err != nil || in2 == nil {
		t.Fatalf("multi-signal incident expected: %v", err)
	}
	if len(in2.AlertIDs) != 2 || in2.Number != 1 {
		t.Fatalf("incident %+v", in2)
	}
	// High EDR alert on jdoe's host joins the same incident (shared user)
	_, in3, err := c.Handle(ctx, det("vendor-sentinelone", schema.SevCritical, t0.Add(3*time.Minute), "sentinelone", host, "execution"))
	if err != nil || in3 == nil || in3.ID != in2.ID {
		t.Fatalf("should join incident: %+v %v", in3, err)
	}
	// Beacon from the host's IP (no user/host) joins via private IP? No — the incident's IP is private and
	// the incident has strong entities, so a bare private-IP alert must not glue on.
	_, in4, _ := c.Handle(ctx, det("ndr-beaconing", schema.SevHigh, t0.Add(4*time.Minute), "netflow", map[string][]string{"ip": {"10.0.0.12", "203.0.113.9"}, "host": {"10.0.0.12"}}, "command-and-control"))
	if in4 == nil {
		t.Fatal("high alert should open or join an incident")
	}
	final, _ := c.Meta.GetIncident(ctx, meta.TenantScope("acme"), in2.ID)
	if final.Severity != schema.SevCritical || final.Score < 85 || len(final.Sources) < 3 {
		t.Fatalf("score/sev/sources: %d %d %v", final.Severity, final.Score, final.Sources)
	}
	if final.Title == "" || final.Summary == "" {
		t.Fatal("title/summary")
	}
	// alerts are linked back
	for _, id := range final.AlertIDs {
		al, _ := c.Meta.GetAlert(ctx, meta.TenantScope("acme"), id)
		if al.IncidentID != final.ID {
			t.Fatalf("alert %s not linked", id)
		}
	}
	_ = a2
	var created, updated int
	for _, n := range *notices {
		switch n.Kind {
		case EvIncidentCreated:
			created++
		case EvIncidentUpdated:
			updated++
		}
	}
	if created < 1 || updated < 1 {
		t.Fatalf("notices created=%d updated=%d", created, updated)
	}
}

func TestHighAlertOpensIncidentAndLowDoesNot(t *testing.T) {
	c, _ := setup()
	ctx := context.Background()
	now := time.Now().UTC()
	_, in, _ := c.Handle(ctx, det("low", schema.SevLow, now, "fortinet", map[string][]string{"host": {"fw"}}))
	if in != nil {
		t.Fatal("low alert opened incident")
	}
	_, in, _ = c.Handle(ctx, det("high", schema.SevHigh, now, "fortinet", map[string][]string{"host": {"srv-1"}}, "initial-access"))
	if in == nil || in.Severity != schema.SevHigh {
		t.Fatal("high alert should open incident")
	}
	if _, _, err := c.Handle(ctx, detect.Detection{RuleID: "x"}); err == nil {
		t.Fatal("tenantless detection accepted")
	}
}
