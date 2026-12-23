package server

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/bhd-cap/logged/internal/meta"
	"github.com/bhd-cap/logged/internal/schema"
)

func TestAllowlistAPI(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	admin, analyst := e.login("admin@bh.test"), e.login("analyst@bh.test") // analyst: acme only
	tadmin, viewer := e.login("tadmin@acme.test"), e.login("viewer@acme.test")

	scanner := map[string]any{"value": "10.0.9.0/24", "name": "Qualys scanner", "reason": "weekly authenticated scans", "side": "source"}
	if code, _ := tadmin.do("POST", "/api/v1/tenants/acme/allowlist", scanner); code != 403 {
		t.Fatalf("client admins can't allowlist: %d", code)
	}
	if code, _ := analyst.do("POST", "/api/v1/tenants/globex/allowlist", scanner); code != 403 {
		t.Fatalf("analyst without access to globex: %d", code)
	}
	if code, _ := analyst.do("POST", "/api/v1/tenants/all/allowlist", scanner); code != 403 {
		t.Fatalf("every-client entries need access to every client: %d", code)
	}
	for _, bad := range []map[string]any{
		{"value": "scanner", "name": "x"}, {"value": "10.0.0.0/4", "name": "x"}, {"value": "10.0.0.5"},
		{"value": "10.0.0.5", "name": "x", "side": "inbound"}, {"value": "10.0.0.5", "name": "x", "rules": []string{"no-such-rule"}},
		{"value": "10.0.0.5", "name": "x", "expires_at": "2020-01-01"},
	} {
		if code, body := analyst.do("POST", "/api/v1/tenants/acme/allowlist", bad); code != 400 {
			t.Fatalf("%v should be refused: %d %v", bad, code, body)
		}
	}
	code, body := analyst.do("POST", "/api/v1/tenants/acme/allowlist", scanner)
	if code != 201 || body["value"] != "10.0.9.0/24" || body["created_by"] != "analyst@bh.test" {
		t.Fatalf("create: %d %v", code, body)
	}
	scannerID := body["id"].(string)
	if code, _ := analyst.do("POST", "/api/v1/tenants/acme/allowlist", map[string]any{"value": "10.0.9.7/24", "name": "dup"}); code != 409 {
		t.Fatalf("same range again: %d", code)
	}
	code, body = admin.do("POST", "/api/v1/tenants/all/allowlist", map[string]any{"value": "203.0.113.66", "name": "CDN listed by a feed", "rules": []string{"intel"},
		"expires_at": time.Now().Add(48 * time.Hour).Format("2006-01-02")})
	if code != 201 || body["tenant_id"] != "" {
		t.Fatalf("every-client entry: %d %v", code, body)
	}
	cdnID := body["id"].(string)
	if code, _ := analyst.do("PATCH", "/api/v1/tenants/acme/allowlist/"+cdnID, map[string]any{"name": "x"}); code != 403 {
		t.Fatalf("analyst editing an every-client entry: %d", code)
	}
	if code, _ := analyst.do("PATCH", "/api/v1/tenants/acme/allowlist/"+scannerID, map[string]any{"value": "10.0.8.0/24"}); code != 400 {
		t.Fatalf("value change: %d", code)
	}

	// client users see their entries and the every-client ones, not others'
	if code, _ := viewer.do("GET", "/api/v1/tenants/acme/allowlist", nil); code != 403 {
		t.Fatalf("viewers don't see detection settings: %d", code)
	}
	admin.do("POST", "/api/v1/tenants/globex/allowlist", map[string]any{"value": "192.0.2.50", "name": "Globex backup"})
	code, body = tadmin.do("GET", "/api/v1/tenants/acme/allowlist", nil)
	if code != 200 || len(body["entries"].([]any)) != 2 || strings.Contains(stringsOf(body), "Globex backup") {
		t.Fatalf("client admin list: %d %v", code, body)
	}

	// the engine follows the list
	if err := e.m.PutIndicator(ctx, &meta.Indicator{Type: "ip", Value: "203.0.113.66", Source: "Feed", Severity: 4}); err != nil {
		t.Fatal(err)
	}
	e.s.ReloadIntel(ctx)
	ev := schema.Event{TenantID: "acme", Timestamp: time.Now(), Category: "network", SrcIP: "10.0.0.7", DstIP: "203.0.113.66", Action: "allow"}
	for _, d := range e.s.Engine.Process(&ev) {
		if strings.HasPrefix(d.RuleID, "intel-") {
			t.Fatalf("allowlisted intel match fired: %+v", d)
		}
	}
	code, body = analyst.do("GET", "/api/v1/tenants/acme/allowlist", nil)
	if !strings.Contains(stringsOf(body), `"hits":1`) {
		t.Fatalf("hit count: %v", body)
	}

	// address details say so, and flag the clash with threat intel
	code, body = analyst.do("GET", "/api/v1/tenants/acme/ip/203.0.113.66", nil)
	if code != 200 || !strings.Contains(stringsOf(body["notes"]), "On the allowlist as CDN listed by a feed") || !strings.Contains(stringsOf(body["notes"]), `"level":"warn"`) {
		t.Fatalf("ip details: %d %v", code, body["notes"])
	}

	// backtests leave out what the allowlist suppresses
	now := time.Now().UTC()
	var evs []schema.Event
	for i, src := range []string{"10.0.9.5", "10.0.9.6", "10.0.9.7", "10.0.0.7", "10.0.0.8"} {
		evs = append(evs, schema.Event{ID: schema.NewID(), TenantID: "acme", Timestamp: now.Add(-time.Duration(i) * time.Minute), Category: "network", SrcIP: src, DstIP: "10.0.0.1", DstPort: 22, Action: "deny"})
	}
	if err := e.s.Store.Insert(ctx, evs); err != nil {
		t.Fatal(err)
	}
	src := "id: t-bt\nname: Denied SSH\nseverity: low\ndetection:\n  s:\n    action: deny\n    dst_port: 22\n  condition: s\n"
	code, body = analyst.do("POST", "/api/v1/tenants/acme/rules/draft/backtest?range=1h", map[string]any{"source": src})
	if code != 200 || body["matches"] != float64(2) || body["allowlist_entries"] != float64(1) {
		t.Fatalf("backtest: %d matches=%v entries=%v", code, body["matches"], body["allowlist_entries"])
	}

	// delete
	if code, _ := analyst.do("DELETE", "/api/v1/tenants/acme/allowlist/"+scannerID, nil); code != 200 {
		t.Fatalf("delete: %d", code)
	}
	if es := e.s.Engine.Allowlist().ForIP("10.0.9.5", "acme", time.Now()); len(es) != 0 {
		t.Fatalf("deleted entry still active: %+v", es)
	}
}
