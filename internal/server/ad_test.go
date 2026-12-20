package server

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/cookiejar"
	"strings"
	"testing"
	"time"

	"github.com/bhd-cap/logged/internal/auth"
	"github.com/bhd-cap/logged/internal/directory"
	"github.com/bhd-cap/logged/internal/meta"
)

// fakeCollector answers relayed sign-ins the way a collector in front of a
// domain controller would, until ctx ends.
func fakeCollector(ctx context.Context, t *testing.T, base, token string) {
	hc := &http.Client{Timeout: 30 * time.Second}
	for ctx.Err() == nil {
		req, _ := http.NewRequestWithContext(ctx, "GET", base+"/api/v1/collectors/auth-wait", nil)
		req.Header.Set("Authorization", "Bearer "+token)
		resp, err := hc.Do(req)
		if err != nil {
			return
		}
		var body struct {
			Request *directory.AuthRequest `json:"request"`
		}
		if resp.StatusCode == 200 {
			json.NewDecoder(resp.Body).Decode(&body)
		}
		resp.Body.Close()
		if resp.StatusCode == 403 {
			time.Sleep(50 * time.Millisecond)
			continue
		}
		if body.Request == nil {
			continue
		}
		rq := body.Request
		res := directory.AuthResult{ID: rq.ID, Code: "invalid", Message: "invalid email or password"}
		switch {
		case rq.Username == "locked@corp.acme.test":
			res.Code, res.Message = "locked", "locked"
		case rq.Password == "Correct-Horse-9" && rq.Config.BaseDN == "DC=corp,DC=acme,DC=test":
			local := strings.SplitN(rq.Username, "@", 2)[0]
			groups := []string{"Domain Users"}
			if local == "jdoe" {
				groups = append(groups, "Logged-Admins")
			}
			res = directory.AuthResult{ID: rq.ID, OK: true, User: &directory.User{DN: "CN=" + local + ",DC=corp,DC=acme,DC=test", GUID: "guid-" + local, DisplayName: strings.ToUpper(local), Groups: groups}}
		}
		b, _ := json.Marshal(res)
		post, _ := http.NewRequestWithContext(ctx, "POST", base+"/api/v1/collectors/auth-result", bytes.NewReader(b))
		post.Header.Set("Authorization", "Bearer "+token)
		if r, err := hc.Do(post); err == nil {
			r.Body.Close()
		}
	}
}

func collectorDo(t *testing.T, e *env, token, method, path string, body any) (int, map[string]any) {
	t.Helper()
	c := &client{e: e, hc: http.DefaultClient, key: token}
	return c.do(method, path, body)
}

func TestActiveDirectorySignIn(t *testing.T) {
	e := setup(t)
	e.s.loginLimit = auth.NewLimiter(1000, time.Minute)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	token, col, err := e.m.CreateCollector(ctx, "acme", "dc-relay", "HQ")
	if err != nil {
		t.Fatal(err)
	}
	gtoken, gcol, _ := e.m.CreateCollector(ctx, "globex", "other", "")
	admin := e.login("admin@bh.test")
	conn := map[string]any{"type": "ad", "name": "Acme AD", "tenant_id": "acme", "domains": []string{"corp.acme.test"},
		"ldap":          map[string]any{"urls": []string{"ldaps://dc01.corp.acme.test"}, "base_dn": "DC=corp,DC=acme,DC=test"},
		"collector_ids": []string{col.ID}, "role_map": map[string]string{"Logged-Admins": "tenant_admin"}}
	for name, bad := range map[string]map[string]any{
		"plain ldap":          {"ldap": map[string]any{"urls": []string{"ldap://dc01"}, "base_dn": "DC=x"}},
		"no collector":        {"collector_ids": []string{}},
		"other client's":      {"collector_ids": []string{gcol.ID}},
		"sync without secret": {"sync_enabled": true, "sync_bind_dn": "CN=svc,DC=corp,DC=acme,DC=test"},
	} {
		b := map[string]any{}
		for k, v := range conn {
			b[k] = v
		}
		for k, v := range bad {
			b[k] = v
		}
		if code, d := admin.do("POST", "/api/v1/settings/sso/connections", b); code != 400 {
			t.Errorf("%s: %d %v", name, code, d)
		}
	}
	code, d := admin.do("POST", "/api/v1/settings/sso/connections", conn)
	if code != 201 {
		t.Fatalf("create: %d %v", code, d)
	}
	connID := d["id"].(string)

	// the collector learns it relays sign-ins; others don't
	if _, hb := collectorDo(t, e, token, "POST", "/api/v1/collectors/heartbeat", map[string]any{"version": "t"}); hb["auth_relay"] != true {
		t.Fatalf("heartbeat: %v", hb)
	}
	if code, _ := collectorDo(t, e, gtoken, "GET", "/api/v1/collectors/auth-wait", nil); code != 403 {
		t.Fatalf("unrelated collector parked: %d", code)
	}
	anon := &client{e: e, hc: &http.Client{}}
	if _, d = anon.do("POST", "/auth/discover", map[string]any{"email": "jdoe@corp.acme.test"}); d["method"] != "password" || d["name"] != "Acme AD" {
		t.Fatalf("discover: %v", d)
	}

	// no collector waiting: a clear answer, quickly
	start := time.Now()
	if code, d = anon.do("POST", "/auth/local", map[string]any{"email": "jdoe@corp.acme.test", "password": "Correct-Horse-9"}); code != 503 || time.Since(start) > 6*time.Second {
		t.Fatalf("offline: %d %v", code, d)
	}
	go fakeCollector(ctx, t, e.srv.URL, token)
	time.Sleep(100 * time.Millisecond)

	jar, _ := cookiejar.New(nil)
	jdoe := &client{e: e, hc: &http.Client{Jar: jar}}
	if code, d = jdoe.do("POST", "/auth/local", map[string]any{"email": "jdoe@corp.acme.test", "password": "wrong"}); code != 401 || d["error"] != "invalid email or password" {
		t.Fatalf("wrong password: %d %v", code, d)
	}
	if code, d = jdoe.do("POST", "/auth/local", map[string]any{"email": "locked@corp.acme.test", "password": "x"}); code != 401 || !strings.Contains(toJSON(d), "locked out") {
		t.Fatalf("locked: %d %v", code, d)
	}
	if code, _ = jdoe.do("POST", "/auth/local", map[string]any{"email": "jdoe@corp.acme.test", "password": ""}); code != 401 {
		t.Fatalf("empty password: %d", code)
	}
	// first sign-in: the group mapping creates the account, then an authenticator is set up
	code, d = jdoe.do("POST", "/auth/local", map[string]any{"email": "JDoe@corp.acme.test", "password": "Correct-Horse-9"})
	if code != 401 || d["mfa_enroll"] != true || d["totp_secret"] == nil {
		t.Fatalf("enroll prompt: %d %v", code, d)
	}
	secret := d["totp_secret"].(string)
	if code, d = jdoe.do("POST", "/auth/local", map[string]any{"email": "jdoe@corp.acme.test", "password": "Correct-Horse-9", "code": "000000"}); code != 401 || d["mfa_enroll"] != true {
		t.Fatalf("bad enrolment code: %d %v", code, d)
	}
	if code, d = jdoe.do("POST", "/auth/local", map[string]any{"email": "jdoe@corp.acme.test", "password": "Correct-Horse-9", "code": auth.TOTPCode(secret, time.Now())}); code != 200 {
		t.Fatalf("enrolled sign-in: %d %v", code, d)
	}
	if code, d = jdoe.do("GET", "/api/v1/me", nil); code != 200 || !strings.Contains(toJSON(d), "tenant_admin") {
		t.Fatalf("session: %d %v", code, d)
	}
	u, _ := e.m.UserByEmail(ctx, "jdoe@corp.acme.test")
	if u.IdpKey != connID+"|guid-jdoe" || u.TOTPSecretEnc == "" || u.TenantID != "acme" || u.Name != "JDOE" {
		t.Fatalf("user: %+v", u)
	}
	// later sign-ins need the code
	again := &client{e: e, hc: &http.Client{}}
	if code, d = again.do("POST", "/auth/local", map[string]any{"email": "jdoe@corp.acme.test", "password": "Correct-Horse-9"}); code != 401 || d["mfa_required"] != true {
		t.Fatalf("code required: %d %v", code, d)
	}
	if code, _ = again.do("POST", "/auth/local", map[string]any{"email": "jdoe@corp.acme.test", "password": "Correct-Horse-9", "code": auth.TOTPCode(secret, time.Now().Add(30*time.Second))}); code != 200 {
		t.Fatalf("second sign-in: %d", code)
	}
	// an admin resets the authenticator: the next sign-in enrolls again
	if code, _ = admin.do("POST", "/api/v1/users/"+u.ID+"/invite", nil); code != 200 {
		t.Fatalf("reset: %d", code)
	}
	if code, d = again.do("POST", "/auth/local", map[string]any{"email": "jdoe@corp.acme.test", "password": "Correct-Horse-9"}); code != 401 || d["mfa_enroll"] != true {
		t.Fatalf("after reset: %d %v", code, d)
	}
	// someone without a mapped group and no invitation is refused
	if code, d = again.do("POST", "/auth/local", map[string]any{"email": "pat@corp.acme.test", "password": "Correct-Horse-9"}); code != 403 || !strings.Contains(toJSON(d), "invited") {
		t.Fatalf("uninvited: %d %v", code, d)
	}
	// a Logged password on an AD address (break-glass) is checked locally, not by AD
	hash, _ := HashPassword("break-glass-password")
	_ = e.m.PutUser(ctx, &meta.User{Email: "bg@corp.acme.test", Role: meta.RoleTenantAdmin, TenantID: "acme", PasswordHash: hash})
	if code, _ = again.do("POST", "/auth/local", map[string]any{"email": "bg@corp.acme.test", "password": "break-glass-password"}); code != 200 {
		t.Fatalf("break-glass: %d", code)
	}

	// directory sync: the first collector gets the job, with the service account
	conn["sync_enabled"], conn["sync_bind_dn"], conn["sync_password"] = true, "CN=svc-logged,OU=Service,DC=corp,DC=acme,DC=test", "svc-pass"
	if code, d = admin.do("PUT", "/api/v1/settings/sso/connections/"+connID, conn); code != 200 || d["sync_secret_set"] != true || strings.Contains(toJSON(d), "svc-pass") {
		t.Fatalf("enable sync: %d %v", code, d)
	}
	_, hb := collectorDo(t, e, token, "POST", "/api/v1/collectors/heartbeat", map[string]any{"version": "t"})
	jobs, _ := hb["directory"].([]any)
	if len(jobs) != 1 || jobs[0].(map[string]any)["password"] != "svc-pass" || hb["directory_version"] == nil {
		t.Fatalf("sync job: %v", hb)
	}
	ver := hb["directory_version"]
	if _, hb = collectorDo(t, e, token, "POST", "/api/v1/collectors/heartbeat", map[string]any{"directory_version": ver}); hb["directory"] != nil {
		t.Fatalf("job resent without a change: %v", hb)
	}
	in := &meta.Incident{TenantID: "acme", Status: meta.IncidentOpen, BaseSeverity: 3, Title: "x", Entities: map[string][]string{"user": {`CORP\da.smith`}}}
	_ = e.m.PutIncident(ctx, in)
	upload := directory.SyncResult{Connection: connID, Domain: "corp.acme.test", Accounts: []directory.Account{
		{GUID: "g1", SAM: "da.smith", UPN: "da.smith@corp.acme.test", Enabled: true, Privileged: []string{"Domain Admins"}},
		{GUID: "g2", SAM: "pat", UPN: "pat@corp.acme.test", Enabled: true},
	}}
	if code, _ := collectorDo(t, e, gtoken, "POST", "/api/v1/collectors/directory", upload); code != 403 {
		t.Fatalf("other collector uploaded: %d", code)
	}
	if code, d := collectorDo(t, e, token, "POST", "/api/v1/collectors/directory", upload); code != 204 {
		t.Fatalf("upload: %d %v", code, d)
	}
	ids, _ := e.m.ListIdentities(ctx, meta.TenantScope("acme"), meta.IdentityFilter{Source: "ad"})
	got, _ := e.m.GetIncident(ctx, meta.AllScope, in.ID)
	if len(ids) != 2 || len(got.Privileged) != 1 || got.Privileged[0].Via[0] != "Domain Admins" {
		t.Fatalf("sync stored: %d accounts, incident %+v", len(ids), got.Privileged)
	}
	if _, d = admin.do("GET", "/api/v1/settings/sso", nil); !strings.Contains(toJSON(d), `"sync_count":2`) {
		t.Fatalf("sync status: %v", d)
	}
}
