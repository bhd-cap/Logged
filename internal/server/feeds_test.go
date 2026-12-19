package server

import (
	"context"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bhd-cap/logged/internal/intelfeed"
	"github.com/bhd-cap/logged/internal/meta"
)

func waitFor(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for i := 0; i < 200; i++ {
		if ok() {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

func TestThreatIntelFeeds(t *testing.T) {
	e := setup(t)
	var round atomic.Int32
	e.s.FeedFetch = func(_ context.Context, f intelfeed.Feed, key string) ([]intelfeed.Item, error) {
		if f.Key != "" && key != "abc123" {
			return nil, intelfeedErr("refused")
		}
		now := time.Now().UTC()
		switch f.ID {
		case "threatfox":
			items := []intelfeed.Item{
				{Type: "ip", Value: "198.51.100.7", Threat: "Cobalt Strike", Severity: 4, Confidence: 100, Seen: now},
				{Type: "domain", Value: "beacon-sync.example", Threat: "Cobalt Strike", Severity: 4, Confidence: 75, Seen: now},
				{Type: "domain", Value: "low-conf.example", Threat: "Cobalt Strike", Severity: 4, Confidence: 25, Seen: now},
				{Type: "url", Value: "https://lumma-drop.example/a", Threat: "Lumma Stealer", Severity: 4, Confidence: 75, Seen: now},
			}
			if round.Load() > 0 { // a new C2 shows up on the next pull
				items = append(items, intelfeed.Item{Type: "ip", Value: "198.51.100.8", Threat: "Cobalt Strike", Severity: 4, Confidence: 100, Seen: now})
			}
			return intelfeed.Normalize(f, items), nil
		case "feodo":
			return intelfeed.Normalize(f, []intelfeed.Item{{Type: "ip", Value: "192.0.2.50", Threat: "QakBot"}}), nil
		}
		return nil, nil
	}
	admin := e.login("admin@bh.test")
	analyst := e.login("analyst@bh.test") // BlackHawk analyst limited to acme
	tadmin := e.login("tadmin@acme.test")

	if code, _ := tadmin.do("GET", "/api/v1/intel/feeds", nil); code != 403 {
		t.Fatalf("client admin saw feeds: %d", code)
	}
	code, d := admin.do("GET", "/api/v1/intel/feeds", nil)
	if code != 200 || len(d["feeds"].([]any)) < 9 || d["keys"].(map[string]any)["abusech"].(map[string]any)["set"] != false {
		t.Fatalf("feeds: %d %v", code, d)
	}
	if code, d = admin.do("PUT", "/api/v1/intel/feeds/threatfox", map[string]any{"enabled": true}); code != 400 || !strings.Contains(toJSON(d), "Auth-Key") {
		t.Fatalf("enabled without key: %d %v", code, d)
	}
	if code, _ := analyst.do("PUT", "/api/v1/intel/feed-keys", map[string]any{"provider": "abusech", "key": "abc123"}); code != 403 {
		t.Fatalf("analyst set a key: %d", code)
	}
	if code, d = admin.do("PUT", "/api/v1/intel/feed-keys", map[string]any{"provider": "abusech", "key": "abc123"}); code != 200 {
		t.Fatalf("set key: %d %v", code, d)
	}
	if _, d = admin.do("GET", "/api/v1/intel/feeds", nil); strings.Contains(toJSON(d), "abc123") {
		t.Fatal("feed key echoed")
	}

	// pull into staging, grouped by threat; low-confidence items are left out
	if code, d = admin.do("POST", "/api/v1/intel/feeds/threatfox/pull", nil); code != 200 || d["last_count"].(float64) != 3 || d["last_applied"].(float64) != 0 {
		t.Fatalf("pull: %d %v", code, d)
	}
	code, d = admin.do("GET", "/api/v1/intel/threats", nil)
	th := d["threats"].([]any)
	if code != 200 || len(th) != 2 || th[0].(map[string]any)["name"] != "Cobalt Strike" || th[0].(map[string]any)["count"].(float64) != 2 || th[0].(map[string]any)["applied"].(float64) != 0 {
		t.Fatalf("threats: %d %v", code, d)
	}
	if e.s.Engine.Intel().Len() != 0 {
		t.Fatal("staging applied indicators")
	}

	// a limited analyst applies only to their clients
	if code, _ := analyst.do("POST", "/api/v1/intel/apply", map[string]any{"threats": []string{"Cobalt Strike"}}); code != 403 {
		t.Fatalf("limited analyst applied to all clients: %d", code)
	}
	if code, _ := analyst.do("POST", "/api/v1/intel/apply", map[string]any{"threats": []string{"Cobalt Strike"}, "tenant_ids": []string{"globex"}}); code != 403 {
		t.Fatalf("limited analyst applied to globex: %d", code)
	}
	if code, d = analyst.do("POST", "/api/v1/intel/apply", map[string]any{"threats": []string{"Lumma Stealer"}, "tenant_ids": []string{"acme"}}); code != 200 || d["applied"].(float64) != 1 {
		t.Fatalf("apply to acme: %d %v", code, d)
	}
	if sc := e.s.Engine.Intel().Scopes("url", "https://lumma-drop.example/a"); len(sc) != 1 || sc[0] != "acme" {
		t.Fatalf("scopes: %v", sc)
	}

	// apply to every client and keep applying new indicators for it
	if code, d = admin.do("POST", "/api/v1/intel/apply", map[string]any{"threats": []string{"Cobalt Strike"}, "automatic": true, "ttl_days": 10}); code != 200 || d["applied"].(float64) != 2 {
		t.Fatalf("apply all: %d %v", code, d)
	}
	inds, _ := e.m.ListIndicators(context.Background(), meta.AllScope, 0)
	for _, i := range inds {
		if i.Value == "198.51.100.7" && (i.TenantID != "" || i.Threat != "Cobalt Strike" || i.Source != "ThreatFox" || i.ExpiresAt.Sub(time.Now()) < 9*24*time.Hour || i.FeedID != "threatfox") {
			t.Fatalf("indicator: %+v", i)
		}
	}
	round.Store(1)
	if code, d = admin.do("POST", "/api/v1/intel/feeds/threatfox/pull", nil); code != 200 || d["last_applied"].(float64) != 3 {
		t.Fatalf("automatic threat on next pull: %d %v", code, d)
	}
	if sc := e.s.Engine.Intel().Scopes("ip", "198.51.100.8"); len(sc) != 1 || sc[0] != "" {
		t.Fatalf("new C2 not applied to all clients: %v", sc)
	}
	_, d = admin.do("GET", "/api/v1/intel/threats?q=cobalt", nil)
	cs := d["threats"].([]any)[0].(map[string]any)
	if cs["applied"].(float64) != 3 || cs["automatic"] == nil || toJSON(cs["applied_to"]) != `[""]` {
		t.Fatalf("threat status: %v", cs)
	}
	if code, d = admin.do("GET", "/api/v1/intel/threats/indicators?threat=Cobalt%20Strike", nil); code != 200 || d["total"].(float64) != 3 {
		t.Fatalf("threat indicators: %d %v", code, d)
	}

	// withdraw removes it everywhere and stops the automatic apply
	if code, d = admin.do("POST", "/api/v1/intel/withdraw", map[string]any{"threat": "Cobalt Strike"}); code != 200 || d["removed"].(float64) != 3 {
		t.Fatalf("withdraw: %d %v", code, d)
	}
	if sc := e.s.Engine.Intel().Scopes("ip", "198.51.100.7"); len(sc) != 0 {
		t.Fatalf("still active: %v", sc)
	}
	_, d = admin.do("GET", "/api/v1/intel/feeds", nil)
	if d["auto_threats"] != nil && len(d["auto_threats"].([]any)) != 0 {
		t.Fatalf("automatic rule kept: %v", d["auto_threats"])
	}

	// a feed in automatic mode applies everything to its clients on each pull
	if code, d = admin.do("PUT", "/api/v1/intel/feeds/feodo", map[string]any{"enabled": true, "mode": "auto", "tenant_ids": []string{"globex"}}); code != 200 {
		t.Fatalf("enable feodo: %d %v", code, d)
	}
	waitFor(t, "feodo's first pull", func() bool {
		sc := e.s.Engine.Intel().Scopes("ip", "192.0.2.50")
		return len(sc) == 1 && sc[0] == "globex"
	})
	if code, _ := admin.do("PUT", "/api/v1/intel/feeds/feodo", map[string]any{"tenant_ids": []string{"nope"}}); code != 400 {
		t.Fatalf("unknown client accepted: %d", code)
	}

	// custom feeds can't point into private networks; catalog feeds can't be deleted
	if code, d = admin.do("POST", "/api/v1/intel/feeds", map[string]any{"name": "Internal", "url": "http://127.0.0.1:9000/list.txt"}); code != 400 {
		t.Fatalf("private custom feed: %d %v", code, d)
	}
	if code, _ := admin.do("DELETE", "/api/v1/intel/feeds/threatfox", nil); code != 400 {
		t.Fatalf("deleted catalog feed: %d", code)
	}
}

type intelfeedErr string

func (e intelfeedErr) Error() string { return string(e) }
