package server

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/bhd-cap/logged/internal/auth"
	"github.com/bhd-cap/logged/internal/connectors"
	"github.com/bhd-cap/logged/internal/correlate"
	"github.com/bhd-cap/logged/internal/detect"
	"github.com/bhd-cap/logged/internal/ingest"
	"github.com/bhd-cap/logged/internal/meta"
	"github.com/bhd-cap/logged/internal/notify"
	"github.com/bhd-cap/logged/internal/parse"
	"github.com/bhd-cap/logged/internal/schema"
	"github.com/bhd-cap/logged/internal/store"
)

type env struct {
	t    *testing.T
	srv  *httptest.Server
	s    *Server
	m    *meta.Meta
	pipe *ingest.Pipeline
}

func setup(t *testing.T) *env {
	t.Helper()
	m := meta.New(meta.NewMemDocs(), "test-secret")
	st := store.NewMemory(100000)
	eng := detect.NewEngine()
	corr := correlate.New(m)
	nd := notify.New(m, "http://x")
	p := parse.New()
	pipe := ingest.New(p, st, eng, corr, m)
	pipe.FlushInterval = 20 * time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	conns := connectors.NewScheduler(m, pipe.SubmitEvents, p)
	s := New(Config{PublicURL: "http://logged.test", LocalLogin: true, Demo: true}, m, st, pipe, eng, corr, nd, conns, auth.NewSessions("test-secret", false), nil, "test")
	for _, id := range []string{"acme", "globex"} {
		if err := m.PutTenant(ctx, &meta.Tenant{ID: id, Name: strings.ToUpper(id), RetentionDays: 395}); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.SyncRules(ctx); err != nil {
		t.Fatal(err)
	}
	pipe.Start(ctx)
	for _, u := range []meta.User{
		{Email: "admin@bh.test", Role: meta.RoleMSSPAdmin, Source: "demo"},
		{Email: "analyst@bh.test", Role: meta.RoleMSSPAnalyst, Source: "demo", TenantAccess: []string{"acme"}},
		{Email: "tadmin@acme.test", Role: meta.RoleTenantAdmin, TenantID: "acme", Source: "demo"},
		{Email: "viewer@acme.test", Role: meta.RoleTenantViewer, TenantID: "acme", Source: "demo"},
	} {
		u := u
		if err := m.PutUser(ctx, &u); err != nil {
			t.Fatal(err)
		}
	}
	srv := httptest.NewServer(s)
	t.Cleanup(srv.Close)
	return &env{t: t, srv: srv, s: s, m: m, pipe: pipe}
}

type client struct {
	e   *env
	hc  *http.Client
	key string
}

func (e *env) login(email string) *client {
	jar, _ := cookiejar.New(nil)
	c := &client{e: e, hc: &http.Client{Jar: jar}}
	if code, _ := c.do("POST", "/auth/demo", map[string]string{"email": email}); code != 200 {
		e.t.Fatalf("login %s: %d", email, code)
	}
	return c
}

func (e *env) keyClient(key string) *client { return &client{e: e, hc: http.DefaultClient, key: key} }

func (c *client) do(method, path string, body any) (int, map[string]any) {
	var rdr io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rdr = bytes.NewReader(b)
	}
	req, _ := http.NewRequest(method, c.e.srv.URL+path, rdr)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Requested-With", "logged")
	if c.key != "" {
		req.Header.Set("Authorization", "Bearer "+c.key)
	}
	resp, err := c.hc.Do(req)
	if err != nil {
		c.e.t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	var out map[string]any
	_ = json.Unmarshal(raw, &out)
	if out == nil {
		out = map[string]any{"_raw": string(raw)}
	}
	return resp.StatusCode, out
}

func TestTenantIsolationAndRBAC(t *testing.T) {
	e := setup(t)
	viewer := e.login("viewer@acme.test")
	tadmin := e.login("tadmin@acme.test")
	admin := e.login("admin@bh.test")
	analyst := e.login("analyst@bh.test")

	for path, want := range map[string]int{
		"/api/v1/tenants/acme/dashboard":   200,
		"/api/v1/tenants/globex/dashboard": 403,
		"/api/v1/tenants/all/dashboard":    403,
		"/api/v1/overview":                 403,
		"/api/v1/tenants/acme/fields":      403, // viewers cannot read raw events
	} {
		if code, _ := viewer.do("GET", path, nil); code != want {
			t.Errorf("viewer %s = %d, want %d", path, code, want)
		}
	}
	if code, _ := viewer.do("POST", "/api/v1/tenants/acme/search", map[string]string{"query": "*"}); code != 403 {
		t.Errorf("viewer search = %d", code)
	}
	// analyst restricted to acme
	if code, _ := analyst.do("GET", "/api/v1/tenants/globex/alerts", nil); code != 403 {
		t.Errorf("restricted analyst saw globex: %d", code)
	}
	if code, d := analyst.do("GET", "/api/v1/tenants", nil); code != 200 || len(d["tenants"].([]any)) != 1 {
		t.Errorf("restricted analyst tenant list: %v", d)
	}
	// tenant admin cannot escalate
	if code, _ := tadmin.do("POST", "/api/v1/users", map[string]any{"email": "evil@acme.test", "role": "mssp_admin"}); code != 403 {
		t.Errorf("tenant admin created provider user: %d", code)
	}
	if code, d := tadmin.do("POST", "/api/v1/users", map[string]any{"email": "new@acme.test", "role": "tenant_analyst", "tenant_id": "globex"}); code != 201 || d["user"].(map[string]any)["tenant_id"] != "acme" {
		t.Errorf("tenant admin user create should be pinned to own tenant: %d %v", code, d)
	}
	if code, _ := tadmin.do("POST", "/api/v1/tenants", map[string]any{"name": "x"}); code != 403 {
		t.Errorf("tenant admin created tenant: %d", code)
	}
	if code, _ := tadmin.do("POST", "/api/v1/api-keys", map[string]any{"name": "k", "scopes": []string{"admin"}}); code != 403 {
		t.Errorf("tenant admin minted admin key: %d", code)
	}
	// provider admin can do it all; retention floor enforced
	if code, _ := admin.do("PUT", "/api/v1/tenants/acme/retention", map[string]int{"days": 90}); code != 400 {
		t.Errorf("retention below floor accepted: %d", code)
	}
	if code, d := admin.do("PUT", "/api/v1/tenants/acme/retention", map[string]int{"days": 730}); code != 200 || d["retention_days"].(float64) != 730 {
		t.Errorf("retention update: %d %v", code, d)
	}
	if code, d := admin.do("PATCH", "/api/v1/tenants/acme", map[string]any{"entra_tenant_ids": []string{"not-a-guid"}}); code != 400 {
		t.Errorf("bad entra id accepted: %d %v", code, d)
	}
}

func TestCSRFRequiredForCookieWrites(t *testing.T) {
	e := setup(t)
	c := e.login("admin@bh.test")
	req, _ := http.NewRequest("POST", e.srv.URL+"/api/v1/tenants", strings.NewReader(`{"name":"X Corp"}`))
	resp, err := c.hc.Do(req) // no X-Requested-With
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 403 {
		t.Fatalf("missing CSRF header allowed: %d", resp.StatusCode)
	}
	if code, _ := (&client{e: e, hc: http.DefaultClient}).do("GET", "/api/v1/me", nil); code != 401 {
		t.Fatalf("anonymous /me: %d", code)
	}
}

func TestIngestSearchAndNoSecretLeaks(t *testing.T) {
	e := setup(t)
	admin := e.login("admin@bh.test")
	// ingest key for acme
	code, d := admin.do("POST", "/api/v1/api-keys", map[string]any{"name": "push", "tenant_id": "acme", "scopes": []string{"ingest", "read"}})
	if code != 201 {
		t.Fatalf("key: %d %v", code, d)
	}
	key := e.keyClient(d["token"].(string))
	lines := []string{
		`<38>Dec 18 09:00:01 web01 sshd[1]: Failed password for root from 203.0.113.9 port 4000 ssh2`,
		`<189>date=2026-12-18 time=09:00:02 devname="FGT" logid="1" type="traffic" subtype="forward" srcip=10.0.0.5 dstip=93.184.216.34 dstport=443 proto=6 action="deny"`,
	}
	req, _ := http.NewRequest("POST", e.srv.URL+"/api/v1/ingest/events?format=raw", strings.NewReader(strings.Join(lines, "\n")))
	req.Header.Set("Authorization", "Bearer "+d["token"].(string))
	resp, _ := http.DefaultClient.Do(req)
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("ingest: %d", resp.StatusCode)
	}
	// tenant key cannot push to another tenant
	if code, _ := key.do("POST", "/api/v1/tenants/globex/ingest/events", []map[string]string{{"message": "x"}}); code != 403 {
		t.Fatalf("cross-tenant ingest: %d", code)
	}
	time.Sleep(150 * time.Millisecond)
	code, res := key.do("POST", "/api/v1/tenants/acme/search", map[string]any{"query": "action:deny OR outcome:failure", "range": "7d"})
	if code != 200 || res["total"].(float64) != 2 {
		t.Fatalf("search: %d %v", code, res)
	}
	code, res = key.do("POST", "/api/v1/tenants/acme/search", map[string]any{"query": "* | stats count() by source_type | sort source_type", "range": "7d"})
	if code != 200 || res["kind"] != "stats" || len(res["rows"].([]any)) != 2 {
		t.Fatalf("stats: %d %v", code, res)
	}
	if code, _ := key.do("POST", "/api/v1/tenants/globex/search", map[string]any{"query": "*"}); code != 403 {
		t.Fatalf("key searched other tenant: %d", code)
	}
	if code, res := key.do("POST", "/api/v1/tenants/acme/search", map[string]any{"query": "src_ip:("}); code != 400 {
		t.Fatalf("bad query: %d %v", code, res)
	}
	// connector with secrets: never echoed
	code, d = admin.do("POST", "/api/v1/connectors", map[string]any{"type": "huntress", "config": map[string]string{"base_url": "http://127.0.0.1:1"},
		"secrets": map[string]string{"api_key": "AKEY", "api_secret": "TOPSECRET"}, "tenant_map": map[string]string{"1": "acme"}})
	if code != 201 {
		t.Fatalf("connector: %d %v", code, d)
	}
	for _, path := range []string{"/api/v1/connectors", "/api/v1/users", "/api/v1/api-keys", "/api/v1/tenants/acme/sources"} {
		req, _ := http.NewRequest("GET", e.srv.URL+path, nil)
		r2, _ := admin.hc.Do(req)
		b, _ := io.ReadAll(r2.Body)
		r2.Body.Close()
		for _, bad := range []string{"TOPSECRET", "secrets_enc", "password_hash", `"hash"`, "token_hash"} {
			if strings.Contains(string(b), bad) {
				t.Errorf("%s leaks %s", path, bad)
			}
		}
	}
	// secrets must go in 'secrets', not config
	if code, _ := admin.do("POST", "/api/v1/connectors", map[string]any{"type": "huntress", "config": map[string]string{"api_secret": "x"}}); code != 400 {
		t.Fatalf("secret in config accepted: %d", code)
	}
}

func TestCollectorIngestHeartbeatAndOneVision(t *testing.T) {
	e := setup(t)
	admin := e.login("admin@bh.test")
	code, d := admin.do("POST", "/api/v1/tenants/acme/collectors", map[string]any{"name": "hq", "config": "inputs:\n  - type: syslog\n    listen: 0.0.0.0:514\n"})
	if code != 201 {
		t.Fatalf("collector: %d %v", code, d)
	}
	tok := d["token"].(string)
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	enc := json.NewEncoder(zw)
	for i := 0; i < 30; i++ {
		_ = enc.Encode(schema.RawEvent{ReceivedAt: time.Now().UTC(), SourceIP: "10.0.0.1", Raw: `<38>Dec 18 09:00:01 web01 sshd[1]: Failed password for root from 203.0.113.9 port 4000 ssh2`})
	}
	zw.Close()
	req, _ := http.NewRequest("POST", e.srv.URL+"/api/v1/ingest/collector", &buf)
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set("Content-Encoding", "gzip")
	resp, _ := http.DefaultClient.Do(req)
	var ack map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&ack)
	resp.Body.Close()
	if resp.StatusCode != 200 || ack["accepted"].(float64) != 30 {
		t.Fatalf("collector ingest: %d %v", resp.StatusCode, ack)
	}
	// bad token
	req, _ = http.NewRequest("POST", e.srv.URL+"/api/v1/ingest/collector", strings.NewReader("{}"))
	req.Header.Set("Authorization", "Bearer lgc_00000000_"+strings.Repeat("0", 48))
	resp, _ = http.DefaultClient.Do(req)
	resp.Body.Close()
	if resp.StatusCode != 401 {
		t.Fatalf("bad collector token: %d", resp.StatusCode)
	}
	// heartbeat returns managed config on version mismatch
	hb, _ := json.Marshal(map[string]any{"version": "1.0.0", "hostname": "hq-lxc", "config_version": 0, "stats": map[string]any{"eps": 12.5}})
	req, _ = http.NewRequest("POST", e.srv.URL+"/api/v1/collectors/heartbeat", bytes.NewReader(hb))
	req.Header.Set("Authorization", "Bearer "+tok)
	resp, _ = http.DefaultClient.Do(req)
	var hr map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&hr)
	resp.Body.Close()
	if !strings.Contains(hr["config"].(string), "syslog") {
		t.Fatalf("heartbeat: %v", hr)
	}
	time.Sleep(200 * time.Millisecond)
	// detections → alert from brute force (30 failures)
	code, al := admin.do("GET", "/api/v1/tenants/acme/alerts", nil)
	if code != 200 || al["total"].(float64) < 1 {
		t.Fatalf("alerts: %v", al)
	}
	// OneVision key sees summaries but cannot search
	code, d = admin.do("POST", "/api/v1/api-keys", map[string]any{"name": "onevision", "scopes": []string{"onevision"}})
	if code != 201 {
		t.Fatal(d)
	}
	ov := e.keyClient(d["token"].(string))
	code, sum := ov.do("GET", "/api/v1/onevision/tenants/acme/summary", nil)
	if code != 200 || sum["posture"].(map[string]any)["tenant_id"] != "acme" {
		t.Fatalf("ov summary: %d %v", code, sum)
	}
	if code, lst := ov.do("GET", "/api/v1/onevision/tenants", nil); code != 200 || len(lst["tenants"].([]any)) != 2 {
		t.Fatalf("ov tenants: %d %v", code, lst)
	}
	if code, _ := ov.do("POST", "/api/v1/tenants/acme/search", map[string]any{"query": "*"}); code != 403 {
		t.Fatalf("onevision key could search raw events: %d", code)
	}
	// webhook (zabbix media type)
	code, d = admin.do("POST", "/api/v1/api-keys", map[string]any{"name": "zbx", "tenant_id": "acme", "scopes": []string{"ingest"}})
	zk := e.keyClient(d["token"].(string))
	if code, r := zk.do("POST", "/api/v1/tenants/acme/ingest/webhook/zabbix", map[string]string{"event_id": "77", "event_name": "Disk full", "severity": "High", "host": "db1", "event_value": "1"}); code != 200 || r["accepted"].(float64) != 1 {
		t.Fatalf("zabbix webhook: %d %v", code, r)
	}
}

func TestRuleLifecycle(t *testing.T) {
	e := setup(t)
	admin := e.login("admin@bh.test")
	src := "id: custom-001\nname: Test rule\nseverity: high\ntactics: [execution]\ndetection:\n  sel:\n    process|endswith: evil.exe\n  condition: sel\n"
	if code, d := admin.do("POST", "/api/v1/rules/validate", map[string]string{"source": "id: x\nname: y\ndetection: {sel: {a|nope: 1}}"}); code != 200 || d["valid"] != false {
		t.Fatalf("validate: %v", d)
	}
	if code, d := admin.do("POST", "/api/v1/rules", map[string]string{"source": src}); code != 201 {
		t.Fatalf("create: %d %v", code, d)
	}
	if code, _ := admin.do("DELETE", "/api/v1/rules/bh-net-001", nil); code != 400 {
		t.Fatal("deleted built-in")
	}
	if code, d := admin.do("PATCH", "/api/v1/rules/bh-net-001", map[string]any{"disable_for": "acme"}); code != 200 || len(d["disabled_tenants"].([]any)) != 1 {
		t.Fatalf("toggle: %v", d)
	}
	viewer := e.login("viewer@acme.test")
	if code, _ := viewer.do("POST", "/api/v1/rules", map[string]string{"source": src}); code != 403 {
		t.Fatal("viewer created rule")
	}
	tadmin := e.login("tadmin@acme.test")
	code, d := tadmin.do("GET", "/api/v1/rules", nil)
	if code != 200 {
		t.Fatal(code)
	}
	for _, r := range d["rules"].([]any) {
		if r.(map[string]any)["source"] != "" {
			t.Fatal("tenant user can read provider rule logic")
		}
	}
}

func TestDownloadsAndMetricsToken(t *testing.T) {
	e := setup(t)
	dir := t.TempDir()
	if err := os.WriteFile(dir+"/logged-collector-linux-amd64", []byte("BIN"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dir+"/secret.txt", []byte("nope"), 0o644); err != nil {
		t.Fatal(err)
	}
	e.s.Cfg.DownloadsDir = dir
	e.s.Cfg.MetricsToken = "tok"
	get := func(path string, hdr ...string) (int, string) {
		req, _ := http.NewRequest("GET", e.srv.URL+path, nil)
		if len(hdr) == 2 {
			req.Header.Set(hdr[0], hdr[1])
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}
	if code, body := get("/downloads/logged-collector-linux-amd64"); code != 200 || body != "BIN" {
		t.Fatalf("binary: %d %q", code, body)
	}
	for _, p := range []string{"/downloads/secret.txt", "/downloads/..%2fsecret.txt", "/downloads/logged-collector-linux-arm64"} {
		if code, _ := get(p); code != 404 {
			t.Fatalf("%s: want 404, got %d", p, code)
		}
	}
	if code, _ := get("/metrics"); code != 401 {
		t.Fatalf("metrics without token: %d", code)
	}
	if code, body := get("/metrics", "Authorization", "Bearer tok"); code != 200 || !strings.Contains(body, "logged_events_received_total") {
		t.Fatalf("metrics with token: %d", code)
	}
}

func TestDetectionsPerDay(t *testing.T) {
	day := func(d int) time.Time { return time.Date(2026, 12, d, 0, 0, 0, 0, time.UTC) }
	alerts := []meta.Alert{
		{Severity: 5, FirstSeen: day(10).Add(3 * time.Hour)},
		{Severity: 4, FirstSeen: day(10).Add(9 * time.Hour)},
		{Severity: 4, FirstSeen: day(12).Add(23 * time.Hour)},
		{Severity: 2, FirstSeen: day(1)}, // outside the window
	}
	h := detectionsPerDay(alerts, nil, day(10).Add(time.Hour), day(12).Add(time.Hour))
	if len(h.Buckets) != 3 || !h.Buckets[0].Equal(day(10)) {
		t.Fatalf("buckets: %v", h.Buckets)
	}
	got := map[string][]float64{}
	for _, s := range h.Series {
		got[s.Name] = s.Values
	}
	if len(h.Series) != 2 || got["critical"][0] != 1 || got["high"][0] != 1 || got["high"][2] != 1 {
		t.Fatalf("series: %+v", h.Series)
	}
}
