package server

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/bhd-cap/logged/internal/meta"
)

func TestEntraSettingsAndDirectorySync(t *testing.T) {
	e := setup(t)
	admin := e.login("admin@bh.test")
	anon := &client{e: e, hc: &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
	if _, d := anon.do("GET", "/api/v1/auth/config", nil); d["entra"] != false {
		t.Fatalf("entra on before setup: %v", d)
	}
	if code, _ := admin.do("PUT", "/api/v1/settings/entra", map[string]any{"client_id": "not-a-guid", "client_secret": "x", "provider_tenant_id": "y"}); code != 400 {
		t.Fatalf("bad ids accepted: %d", code)
	}
	app := map[string]any{"client_id": "3f2504e0-4f89-11d3-9a0c-0305e82c3301", "client_secret": "entra-secret", "provider_tenant_id": "11111111-2222-3333-4444-555555555555"}
	code, d := admin.do("PUT", "/api/v1/settings/entra", app)
	if code != 200 || d["source"] != "settings" || d["secret_set"] != true || strings.Contains(toJSON(d), "entra-secret") {
		t.Fatalf("save: %d %v", code, d)
	}
	if _, d = anon.do("GET", "/api/v1/auth/config", nil); d["entra"] != true {
		t.Fatalf("entra off after setup: %v", d)
	}
	req, _ := http.NewRequest("GET", e.srv.URL+"/auth/login?hint=pat@acme.test", nil)
	resp, err := anon.hc.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if loc := resp.Header.Get("Location"); resp.StatusCode != 302 || !strings.Contains(loc, "login.microsoftonline.com") || !strings.Contains(loc, "client_id=3f2504e0") {
		t.Fatalf("authorize redirect: %d %s", resp.StatusCode, loc)
	}
	// the platform directory can't be mapped to a client
	if code, _ := admin.do("PATCH", "/api/v1/tenants/acme", map[string]any{"entra_tenant_ids": []string{"11111111-2222-3333-4444-555555555555"}}); code != 400 {
		t.Fatalf("provider directory mapped to a client: %d", code)
	}
	admin.do("PATCH", "/api/v1/tenants/acme", map[string]any{"entra_tenant_ids": []string{"aaaaaaaa-2222-3333-4444-555555555555"}})
	if _, d = admin.do("GET", "/api/v1/settings/entra", nil); len(d["clients"].([]any)) != 1 {
		t.Fatalf("clients: %v", d)
	}

	// a directory sync stores accounts and re-scores open incidents
	ctx := context.Background()
	in := &meta.Incident{TenantID: "acme", Status: meta.IncidentOpen, BaseSeverity: 4, Title: "x", Entities: map[string][]string{"user": {"ga@acme.test"}}}
	_ = e.m.PutIncident(ctx, in)
	if err := e.s.onDirectorySync(ctx, "acme", "entra", "aaaaaaaa-2222-3333-4444-555555555555", []meta.Identity{
		{ExternalID: "u1", UPN: "ga@acme.test", Enabled: true, Privileged: true, PrivilegedVia: []string{"Global Administrator"}},
		{ExternalID: "u2", UPN: "pat@acme.test", Enabled: true},
	}); err != nil {
		t.Fatal(err)
	}
	got, _ := e.m.GetIncident(ctx, meta.AllScope, in.ID)
	if len(got.Privileged) != 1 || got.Privileged[0].Via[0] != "Global Administrator" {
		t.Fatalf("incident: %+v", got.Privileged)
	}
	code, d = admin.do("GET", "/api/v1/tenants/acme/identities?privileged=1", nil)
	if code != 200 || d["matched"].(float64) != 1 || d["summary"].(map[string]any)["accounts"].(float64) != 2 || len(d["directories"].([]any)) != 1 {
		t.Fatalf("identities: %d %v", code, d)
	}
	if code, _ = e.login("viewer@acme.test").do("GET", "/api/v1/tenants/acme/identities", nil); code != 403 {
		t.Fatalf("viewer saw accounts: %d", code)
	}
	if code, _ = e.login("tadmin@acme.test").do("GET", "/api/v1/tenants/globex/identities", nil); code != 403 {
		t.Fatalf("cross-client accounts: %d", code)
	}
	// removing the app turns Microsoft sign-in off
	if code, _ := admin.do("PUT", "/api/v1/settings/entra", map[string]any{"client_id": ""}); code != 200 {
		t.Fatalf("remove: %d", code)
	}
	if _, d = anon.do("GET", "/api/v1/auth/config", nil); d["entra"] != false {
		t.Fatalf("entra still on: %v", d)
	}
}
