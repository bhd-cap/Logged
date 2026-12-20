package meta

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

func conformance(t *testing.T, m *Meta) {
	ctx := context.Background()
	for _, id := range []string{"acme", "globex"} {
		if err := m.PutTenant(ctx, &Tenant{ID: id, Name: strings.ToUpper(id), RetentionDays: 395, EntraTenantIDs: []string{id + "-tid"}}); err != nil {
			t.Fatal(err)
		}
	}
	if err := m.PutTenant(ctx, &Tenant{ID: "Bad ID"}); err == nil {
		t.Fatal("expected invalid tenant id")
	}
	ts, err := m.ListTenants(ctx, AllScope)
	if err != nil || len(ts) != 2 || ts[0].ID != "acme" {
		t.Fatalf("tenants %v %v", ts, err)
	}
	if ts, _ := m.ListTenants(ctx, TenantScope("globex")); len(ts) != 1 || ts[0].ID != "globex" {
		t.Fatalf("scoped tenants %v", ts)
	}
	if tn, err := m.TenantByEntraTID(ctx, "GLOBEX-TID"); err != nil || tn.ID != "globex" {
		t.Fatalf("entra lookup %v %v", tn, err)
	}

	// Users: role/tenant consistency
	if err := m.PutUser(ctx, &User{Email: "a@x.com", Role: RoleTenantAdmin}); err == nil {
		t.Fatal("tenant role without tenant should fail")
	}
	u := &User{Email: "Analyst@BlackHawk.example", Name: "Ana", Role: RoleMSSPAnalyst}
	if err := m.PutUser(ctx, u); err != nil {
		t.Fatal(err)
	}
	if got, err := m.UserByEmail(ctx, "analyst@blackhawk.example"); err != nil || got.ID != u.ID {
		t.Fatalf("user by email %v %v", got, err)
	}
	cu := &User{Email: "joe@acme.example", Role: RoleTenantViewer, TenantID: "acme", EntraOID: "oid-1", InviteHash: "ih-1"}
	_ = m.PutUser(ctx, cu)
	if got, err := m.UserByInviteHash(ctx, "ih-1"); err != nil || got.ID != cu.ID {
		t.Fatalf("user by invite hash %v %v", got, err)
	}
	if _, err := m.UserByInviteHash(ctx, "nope"); err == nil {
		t.Fatal("unknown invite hash found a user")
	}
	cu.IdpKey = "okta-acme|00u1"
	_ = m.PutUser(ctx, cu)
	if got, err := m.UserByIdpKey(ctx, "okta-acme|00u1"); err != nil || got.ID != cu.ID {
		t.Fatalf("user by idp key %v %v", got, err)
	}
	if a, _, _, err := m.SyncIdentities(ctx, "acme", "ad", "corp.acme.example", []Identity{
		{ExternalID: "g1", UPN: "da@corp.acme.example", Privileged: true, PrivilegedVia: []string{"Domain Admins"}},
		{ExternalID: "g2", UPN: "pat@corp.acme.example"},
	}); err != nil || a != 2 {
		t.Fatalf("sync identities: %d %v", a, err)
	}
	if priv, err := m.ListIdentities(ctx, TenantScope("acme"), IdentityFilter{Privileged: true}); err != nil || len(priv) != 1 || priv[0].PrivilegedVia[0] != "Domain Admins" {
		t.Fatalf("privileged identities: %+v %v", priv, err)
	}
	if other, _ := m.ListIdentities(ctx, TenantScope("globex"), IdentityFilter{}); len(other) != 0 {
		t.Fatalf("identities crossed tenants: %+v", other)
	}
	if users, _ := m.ListUsers(ctx, TenantScope("acme")); len(users) != 1 {
		t.Fatalf("acme users %v", users)
	}
	if got, _ := m.UserByEntraOID(ctx, "oid-1"); got == nil || got.TenantID != "acme" {
		t.Fatalf("by oid")
	}

	// API keys
	tok, key, err := m.CreateAPIKey(ctx, "acme", "onevision", []string{ScopeRead}, u.ID, 0)
	if err != nil {
		t.Fatal(err)
	}
	if k, err := m.VerifyAPIKey(ctx, tok); err != nil || k.ID != key.ID {
		t.Fatalf("verify %v", err)
	}
	if _, err := m.VerifyAPIKey(ctx, tok[:len(tok)-1]+"0"); err == nil && !strings.HasSuffix(tok, "0") {
		t.Fatal("tampered key accepted")
	}
	if _, err := m.VerifyAPIKey(ctx, "garbage"); err == nil {
		t.Fatal("garbage accepted")
	}

	// Collectors
	ctok, col, err := m.CreateCollector(ctx, "acme", "hq", "NYC")
	if err != nil {
		t.Fatal(err)
	}
	if c, err := m.VerifyCollectorToken(ctx, ctok); err != nil || c.ID != col.ID {
		t.Fatalf("collector verify %v", err)
	}
	ntok, _, err := m.RotateCollectorToken(ctx, TenantScope("acme"), col.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.VerifyCollectorToken(ctx, ctok); err == nil {
		t.Fatal("old collector token still valid")
	}
	if _, err := m.VerifyCollectorToken(ctx, ntok); err != nil {
		t.Fatal("new collector token invalid")
	}

	// Connector secrets round-trip and never stored in clear
	c := &Connector{TenantID: "", Type: "huntress", Name: "Huntress MSP", Enabled: true, TenantMap: map[string]string{"123": "acme"}}
	if err := m.SetConnectorSecrets(c, map[string]string{"api_key": "k", "api_secret": "s3cr3t"}); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(c.SecretsEnc, "s3cr3t") {
		t.Fatal("secret in clear")
	}
	if err := m.PutConnector(ctx, c); err != nil {
		t.Fatal(err)
	}
	got, _ := m.GetConnector(ctx, AllScope, c.ID)
	sec, err := m.ConnectorSecrets(got)
	if err != nil || sec["api_secret"] != "s3cr3t" {
		t.Fatalf("secrets %v %v", sec, err)
	}
	// Global connector hidden from tenant scope without IncludeGlobal
	if _, err := m.GetConnector(ctx, Scope{Tenants: []string{"acme"}}, c.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("global row visible to tenant-only scope: %v", err)
	}

	// Alerts: isolation, filters, dedup
	now := time.Now().UTC()
	for i := 0; i < 5; i++ {
		a := &Alert{TenantID: "acme", RuleID: "r1", Title: "brute force", Severity: uint8(1 + i), LastSeen: now.Add(time.Duration(-i) * time.Minute), FirstSeen: now, DedupKey: "r1|1.2.3.4"}
		if i > 0 {
			a.DedupKey = ""
		}
		if err := m.PutAlert(ctx, a); err != nil {
			t.Fatal(err)
		}
	}
	_ = m.PutAlert(ctx, &Alert{TenantID: "globex", RuleID: "r1", Title: "other", Severity: 5, LastSeen: now})
	as, err := m.ListAlerts(ctx, TenantScope("acme"), AlertFilter{MinSev: 4})
	if err != nil || len(as) != 2 {
		t.Fatalf("sev filter %d %v", len(as), err)
	}
	for _, a := range as {
		if a.TenantID != "acme" {
			t.Fatal("cross-tenant alert")
		}
	}
	if n, _ := m.CountAlerts(ctx, AllScope, AlertFilter{}); n != 6 {
		t.Fatalf("count all %d", n)
	}
	if a, err := m.FindAlertByDedup(ctx, "acme", "r1|1.2.3.4", now.Add(-time.Hour)); err != nil || a.Severity != 1 {
		t.Fatalf("dedup %v %v", a, err)
	}
	if _, err := m.FindAlertByDedup(ctx, "globex", "r1|1.2.3.4", now.Add(-time.Hour)); err == nil {
		t.Fatal("dedup crossed tenants")
	}
	// Cross-tenant write rejected
	if err := m.Docs.Put(ctx, TenantScope("globex"), KAlerts, as[0].ID, "globex", &as[0]); err == nil {
		t.Fatal("overwrote another tenant's row")
	}

	// Incidents get per-tenant numbers
	i1 := &Incident{TenantID: "acme", Title: "a", LastSeen: now}
	i2 := &Incident{TenantID: "acme", Title: "b", LastSeen: now}
	i3 := &Incident{TenantID: "globex", Title: "c", LastSeen: now}
	for _, in := range []*Incident{i1, i2, i3} {
		if err := m.PutIncident(ctx, in); err != nil {
			t.Fatal(err)
		}
	}
	if i1.Number != 1 || i2.Number != 2 || i3.Number != 1 {
		t.Fatalf("numbers %d %d %d", i1.Number, i2.Number, i3.Number)
	}
	if ins, _ := m.ListIncidents(ctx, TenantScope("acme"), IncidentFilter{Status: []string{IncidentOpen}}); len(ins) != 2 {
		t.Fatalf("incidents %d", len(ins))
	}

	// Rules: global + tenant
	_ = m.PutRule(ctx, &Rule{ID: "g1", Name: "global", Enabled: true, Source: "x"})
	_ = m.PutRule(ctx, &Rule{ID: "t1", TenantID: "acme", Name: "acme only", Enabled: true, Source: "y"})
	if rs, _ := m.ListRules(ctx, TenantScope("acme")); len(rs) != 2 {
		t.Fatalf("acme rules %d", len(rs))
	}
	if rs, _ := m.ListRules(ctx, TenantScope("globex")); len(rs) != 1 {
		t.Fatalf("globex rules %d", len(rs))
	}

	// Notifications encrypt URLs
	n := &Notification{TenantID: "", Name: "Teams SOC", Type: "teams", Enabled: true, MinSeverity: 4}
	if err := m.PutNotification(ctx, n, "https://contoso.webhook.office.com/abc/secret", ""); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(n.URLEnc, "secret") || n.URLHint != "https://contoso.webhook.office.com/…" {
		t.Fatalf("hint %q", n.URLHint)
	}
	if url, _ := m.NotificationSecrets(n); !strings.HasSuffix(url, "/abc/secret") {
		t.Fatal("decrypt url")
	}

	// Vulns upsert keeps first_seen
	v := &Vulnerability{TenantID: "acme", AssetIP: "10.0.0.5", CVE: "CVE-2024-3400", Title: "PAN-OS", Severity: 5, Scanner: "import"}
	_ = m.UpsertVulnerability(ctx, v)
	first := v.FirstSeen
	time.Sleep(5 * time.Millisecond)
	v2 := &Vulnerability{TenantID: "acme", AssetIP: "10.0.0.5", CVE: "CVE-2024-3400", Title: "PAN-OS", Severity: 5, Scanner: "import"}
	_ = m.UpsertVulnerability(ctx, v2)
	if !v2.FirstSeen.Equal(first) || v2.ID != v.ID {
		t.Fatal("vuln upsert")
	}
	// Scanner findings: accepted stays accepted, fixed reopens
	sf := &Vulnerability{TenantID: "acme", AssetIP: "10.0.0.9", Check: "lg-telnet", Port: 23, Proto: "tcp", Title: "Telnet", Severity: 3, Scanner: "logged"}
	if fresh, err := m.UpsertScanFinding(ctx, sf); err != nil || !fresh {
		t.Fatalf("scan finding: %v %v", fresh, err)
	}
	sf.Title = "Telnet is enabled (new wording)" // title changes must not create a second finding
	if fresh, _ := m.UpsertScanFinding(ctx, sf); fresh {
		t.Fatal("re-detection counted as new")
	}
	gv, _ := m.GetVulnerability(ctx, TenantScope("acme"), sf.ID)
	gv.Status, gv.Note = "fixed", ""
	_ = m.PutVulnerability(ctx, gv)
	if fresh, _ := m.UpsertScanFinding(ctx, sf); !fresh || sf.Status != "open" {
		t.Fatal("fixed finding did not reopen")
	}
	gv, _ = m.GetVulnerability(ctx, TenantScope("acme"), sf.ID)
	gv.Status = "accepted"
	_ = m.PutVulnerability(ctx, gv)
	if fresh, _ := m.UpsertScanFinding(ctx, sf); fresh || sf.Status != "accepted" {
		t.Fatal("accepted finding changed status")
	}
	if _, err := m.GetVulnerability(ctx, TenantScope("globex"), sf.ID); err == nil {
		t.Fatal("finding visible to another tenant")
	}
	// Scan runs and assets
	for i, id := range []string{"run1", "run2"} {
		r := &ScanRun{ID: id, TenantID: "acme", CollectorID: "c1", Status: "complete", Received: time.Now().Add(time.Duration(i) * time.Minute)}
		if err := m.PutScan(ctx, r); err != nil {
			t.Fatal(err)
		}
	}
	if rs, err := m.ListScans(ctx, TenantScope("acme"), "c1", 10); err != nil || len(rs) != 2 || rs[0].ID != "run2" {
		t.Fatalf("scans: %v %v", rs, err)
	}
	if rs, _ := m.ListScans(ctx, TenantScope("globex"), "", 10); len(rs) != 0 {
		t.Fatal("scans leaked across tenants")
	}
	if err := m.PutAsset(ctx, &Asset{TenantID: "acme", IP: "10.0.0.9", OS: "Cisco IOS", LastSeen: time.Now()}); err != nil {
		t.Fatal(err)
	}
	if as, err := m.ListAssets(ctx, TenantScope("acme"), 10); err != nil || len(as) != 1 || as[0].ID != AssetID("acme", "10.0.0.9") {
		t.Fatalf("assets: %v %v", as, err)
	}
	if as, _ := m.ListAssets(ctx, TenantScope("globex"), 10); len(as) != 0 {
		t.Fatal("assets leaked across tenants")
	}
	// Audit
	_ = m.Audit(ctx, AuditEntry{TenantID: "acme", UserID: u.ID, Action: "login", Resource: "session"})
	if es, _ := m.ListAudit(ctx, TenantScope("acme"), time.Time{}, 10); len(es) != 1 {
		t.Fatalf("audit %d", len(es))
	}
}

func TestMemoryMeta(t *testing.T) { conformance(t, New(NewMemDocs(), "test-key")) }

// Runs when LOGGED_TEST_POSTGRES is set, e.g. postgres://postgres@127.0.0.1:5432/logged_test
func TestPostgresMeta(t *testing.T) {
	dsn := os.Getenv("LOGGED_TEST_POSTGRES")
	if dsn == "" {
		t.Skip("LOGGED_TEST_POSTGRES not set")
	}
	ctx := context.Background()
	// fresh schema each run
	conn, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range AllKinds {
		_, _ = conn.Exec(ctx, "DROP TABLE IF EXISTS "+k.Name)
	}
	conn.Close(ctx)
	pg, err := NewPGDocs(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer pg.Close()
	if !pg.RLSEnabled() {
		t.Fatal("RLS should be enabled for a superuser test connection")
	}
	m := New(pg, "test-key")
	conformance(t, m)

	// RLS proof: even a raw query without a tenant predicate only sees the scoped tenant.
	err = pg.tx(ctx, Scope{Tenants: []string{"acme"}}, func(tx pgx.Tx) error {
		var n int
		if err := tx.QueryRow(ctx, "SELECT count(*) FROM alerts").Scan(&n); err != nil {
			return err
		}
		if n != 5 {
			t.Errorf("RLS: raw count under acme scope = %d, want 5", n)
		}
		var g int
		if err := tx.QueryRow(ctx, "SELECT count(*) FROM alerts WHERE tenant_id = 'globex'").Scan(&g); err != nil {
			return err
		}
		if g != 0 {
			t.Errorf("RLS: globex rows visible from acme scope: %d", g)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestSyncIdentities(t *testing.T) {
	m := New(NewMemDocs(), "k")
	ctx := context.Background()
	_ = m.PutTenant(ctx, &Tenant{ID: "acme", Name: "Acme"})
	a, u, r, err := m.SyncIdentities(ctx, "acme", "ad", "corp.acme.test", []Identity{
		{ExternalID: "g1", UPN: "jdoe@corp.acme.test", SAM: "jdoe", Enabled: true},
		{ExternalID: "g2", UPN: "admin@corp.acme.test", SAM: "admin", Enabled: true, Privileged: true, PrivilegedVia: []string{"Domain Admins"}},
	})
	if err != nil || a != 2 || u != 0 || r != 0 {
		t.Fatalf("first sync: %d %d %d %v", a, u, r, err)
	}
	a, u, r, _ = m.SyncIdentities(ctx, "acme", "ad", "corp.acme.test", []Identity{{ExternalID: "g2", UPN: "admin@corp.acme.test", Privileged: true}})
	if a != 0 || u != 1 || r != 1 {
		t.Fatalf("second sync: %d %d %d", a, u, r)
	}
	priv, _ := m.ListIdentities(ctx, TenantScope("acme"), IdentityFilter{Privileged: true})
	if len(priv) != 1 || priv[0].TenantID != "acme" || priv[0].Source != "ad" {
		t.Fatalf("privileged: %+v", priv)
	}
	// another directory in the same client is untouched
	_, _, _, _ = m.SyncIdentities(ctx, "acme", "entra", "tid-1", []Identity{{ExternalID: "o1", UPN: "x@acme.test"}})
	all, _ := m.ListIdentities(ctx, TenantScope("acme"), IdentityFilter{})
	if len(all) != 2 {
		t.Fatalf("all: %+v", all)
	}
}
