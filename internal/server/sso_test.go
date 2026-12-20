package server

import (
	"net/http"
	"net/http/cookiejar"
	"strings"
	"testing"
	"time"

	"github.com/bhd-cap/logged/internal/auth"
	"github.com/bhd-cap/logged/internal/auth/oidctest"
	"github.com/bhd-cap/logged/internal/meta"
)

// ssoSignIn runs the browser side of a sign-in: start at Logged, "sign in" at
// the fake provider, return to the callback. It returns where Logged sent the
// browser at the end and the client holding any session.
func ssoSignIn(t *testing.T, e *env, idp *oidctest.Provider, start string, claims map[string]any) (string, *client) {
	t.Helper()
	jar, _ := cookiejar.New(nil)
	hc := &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := hc.Get(e.srv.URL + start)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	loc := resp.Header.Get("Location")
	if resp.StatusCode != 302 || !strings.HasPrefix(loc, idp.URL) {
		return loc, nil // refused before reaching the provider
	}
	idp.Claims = claims
	cb, err := idp.Authorize(loc)
	if err != nil {
		t.Fatal(err)
	}
	cb = strings.Replace(cb, "http://logged.test", e.srv.URL, 1)
	resp, err = hc.Get(cb)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	return resp.Header.Get("Location"), &client{e: e, hc: hc}
}

func TestSingleSignOn(t *testing.T) {
	e := setup(t)
	e.s.MailHook = (&mailbox{}).hook
	e.s.loginLimit = auth.NewLimiter(1000, time.Minute)
	okta := oidctest.New("okta-client", "okta-secret")
	defer okta.Close()
	admin := e.login("admin@bh.test")
	tadmin := e.login("tadmin@acme.test")

	conn := map[string]any{"type": "okta", "name": "Acme Okta", "tenant_id": "acme", "domains": []string{"Acme.test"},
		"issuer": okta.URL + "/", "client_id": "okta-client", "client_secret": "okta-secret", "role_map": map[string]string{"Logged-Admins": "tenant_admin"}}
	if code, _ := tadmin.do("POST", "/api/v1/settings/sso/connections", conn); code != 403 {
		t.Fatalf("client admin configured sign-in: %d", code)
	}
	for name, bad := range map[string]map[string]any{
		"provider role for a client": {"role_map": map[string]string{"x": "mssp_admin"}},
		"plain http issuer":          {"issuer": "http://okta.example.com"},
		"no domains":                 {"domains": []string{}},
		"unknown client":             {"tenant_id": "nope"},
		"issuer that isn't OIDC":     {"issuer": okta.URL + "/nothing-here"},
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
	if code != 201 || d["secret_set"] != true || toJSON(d["domains"]) != `["acme.test"]` {
		t.Fatalf("create: %d %v", code, d)
	}
	id := d["id"].(string)
	if code, _ := admin.do("POST", "/api/v1/settings/sso/connections", conn); code != 400 {
		t.Fatalf("second connection for the same domain: %d", code)
	}
	if _, d = admin.do("GET", "/api/v1/settings/sso", nil); strings.Contains(toJSON(d), "okta-secret") || strings.Contains(toJSON(d), "secret_enc") {
		t.Fatalf("secret echoed: %v", d)
	}
	start := "/auth/sso/login?conn=" + id + "&return=%2Ft%2Facme"

	// not invited, no group mapping: refused
	if loc, _ := ssoSignIn(t, e, okta, start, map[string]any{"sub": "00u-stranger", "email": "stranger@acme.test", "email_verified": true}); !strings.Contains(loc, "not+been+invited") {
		t.Fatalf("uninvited: %s", loc)
	}
	// invited: "best available" picks the domain's Okta, and the invitation page sends them there
	code, d = tadmin.do("POST", "/api/v1/users", map[string]any{"email": "pat@acme.test", "role": "tenant_analyst"})
	if code != 201 || d["invite"].(map[string]any)["sign_in"] != "sso:"+id {
		t.Fatalf("invite: %d %v", code, d)
	}
	loc, pat := ssoSignIn(t, e, okta, start, map[string]any{"sub": "00u-pat", "email": "Pat@acme.test", "email_verified": true, "name": "Pat"})
	if loc != "/t/acme" {
		t.Fatalf("invited sign-in: %s", loc)
	}
	if code, d = pat.do("GET", "/api/v1/me", nil); code != 200 || !strings.Contains(toJSON(d), "pat@acme.test") {
		t.Fatalf("session: %d %v", code, d)
	}
	u, _ := e.m.UserByEmail(t.Context(), "pat@acme.test")
	if u.IdpKey != id+"|00u-pat" || u.InviteHash != "" || u.SignIn != "sso:"+id || u.Role != meta.RoleTenantAnalyst {
		t.Fatalf("linked user: %+v", u)
	}
	// group mapping creates the account and sets the role
	if loc, _ = ssoSignIn(t, e, okta, start, map[string]any{"sub": "00u-boss", "email": "boss@acme.test", "groups": []string{"Everyone", "logged-admins"}}); loc != "/t/acme" {
		t.Fatalf("group mapped: %s", loc)
	}
	if boss, _ := e.m.UserByEmail(t.Context(), "boss@acme.test"); boss == nil || boss.Role != meta.RoleTenantAdmin || boss.TenantID != "acme" {
		t.Fatalf("boss: %+v", boss)
	}
	// wrong domain, unverified email, someone else's account
	if loc, _ = ssoSignIn(t, e, okta, start, map[string]any{"sub": "00u-x", "email": "x@elsewhere.test", "groups": []string{"Logged-Admins"}}); !strings.Contains(loc, "error=") {
		t.Fatalf("other domain: %s", loc)
	}
	if loc, _ = ssoSignIn(t, e, okta, start, map[string]any{"sub": "00u-y", "email": "y@acme.test", "email_verified": false, "groups": []string{"Logged-Admins"}}); !strings.Contains(loc, "verified") {
		t.Fatalf("unverified: %s", loc)
	}
	if code, _ := admin.do("POST", "/api/v1/users", map[string]any{"email": "spy@acme.test", "role": "tenant_viewer", "tenant_id": "globex", "sign_in": "local"}); code != 201 {
		t.Fatalf("globex user: %d", code)
	}
	if loc, _ = ssoSignIn(t, e, okta, start, map[string]any{"sub": "00u-spy", "email": "spy@acme.test"}); !strings.Contains(loc, "different+organization") {
		t.Fatalf("cross-organization link: %s", loc)
	}
	if loc, _ = ssoSignIn(t, e, okta, start, map[string]any{"sub": "00u-other", "email": "pat@acme.test"}); !strings.Contains(loc, "different+sign-in") {
		t.Fatalf("second identity took over pat: %s", loc)
	}

	// Google: one BlackHawk app, organizations told apart by Workspace domain
	google := oidctest.New("123-abc.apps.googleusercontent.com", "g-secret")
	defer google.Close()
	e.s.GoogleIssuer = google.URL
	if code, _ := admin.do("POST", "/api/v1/settings/sso/connections", map[string]any{"type": "google", "name": "Globex Google", "tenant_id": "globex", "domains": []string{"globex.test"}}); code != 400 {
		t.Fatalf("google connection before the app: %d", code)
	}
	if code, d = admin.do("PUT", "/api/v1/settings/sso/google", map[string]any{"client_id": "123-abc.apps.googleusercontent.com", "client_secret": "g-secret"}); code != 200 || d["google_secret_set"] != true {
		t.Fatalf("google app: %d %v", code, d)
	}
	if code, d = admin.do("POST", "/api/v1/settings/sso/connections", map[string]any{"type": "google", "name": "Globex Google", "tenant_id": "globex",
		"domains": []string{"globex.test"}, "allow_jit": true, "default_role": "tenant_viewer"}); code != 201 {
		t.Fatalf("google connection: %d %v", code, d)
	}
	anon := &client{e: e, hc: &http.Client{}}
	if _, d = anon.do("GET", "/api/v1/auth/config", nil); d["google"] != true || d["sso"] != true {
		t.Fatalf("auth config: %v", d)
	}
	gStart := "/auth/sso/login?conn=google&return=%2F"
	if loc, _ = ssoSignIn(t, e, google, gStart, map[string]any{"sub": "g-1", "email": "ann@globex.test", "email_verified": true, "hd": "globex.test"}); loc != "/" {
		t.Fatalf("google workspace sign-in: %s", loc)
	}
	if ann, _ := e.m.UserByEmail(t.Context(), "ann@globex.test"); ann == nil || ann.TenantID != "globex" || ann.Role != meta.RoleTenantViewer {
		t.Fatalf("ann: %+v", ann)
	}
	if loc, _ = ssoSignIn(t, e, google, gStart, map[string]any{"sub": "g-2", "email": "someone@gmail.test", "email_verified": true}); !strings.Contains(loc, "personal+Google") {
		t.Fatalf("consumer account: %s", loc)
	}
	if loc, _ = ssoSignIn(t, e, google, gStart, map[string]any{"sub": "g-3", "email": "pat@acme.test", "email_verified": true, "hd": "acme.test"}); !strings.Contains(loc, "isn%27t+enabled") && !strings.Contains(loc, "isn't+enabled") {
		t.Fatalf("workspace without a Google connection: %s", loc)
	}

	// discovery answers per domain
	for email, want := range map[string]string{"anyone@acme.test": "sso", "ann@globex.test": "sso", "x@unknown.test": "local"} {
		if _, d = anon.do("POST", "/auth/discover", map[string]any{"email": email, "return": "/t/acme"}); d["method"] != want {
			t.Errorf("discover %s: %v", email, d)
		}
	}
	if _, d = anon.do("POST", "/auth/discover", map[string]any{"email": "anyone@acme.test"}); !strings.Contains(d["url"].(string), "conn="+id) {
		t.Fatalf("discover url: %v", d)
	}

	// a tampered state is refused; turning a connection off stops it
	if loc, _ = ssoSignIn(t, e, okta, "/auth/sso/login?conn=nope", nil); !strings.Contains(loc, "error=") {
		t.Fatalf("unknown connection: %s", loc)
	}
	off := false
	conn["enabled"] = &off
	if code, _ := admin.do("PUT", "/api/v1/settings/sso/connections/"+id, conn); code != 200 {
		t.Fatalf("disable: %d", code)
	}
	if loc, _ = ssoSignIn(t, e, okta, start, nil); !strings.Contains(loc, "isn%27t+available") && !strings.Contains(loc, "available") {
		t.Fatalf("disabled connection: %s", loc)
	}
	if _, d = tadmin.do("GET", "/api/v1/sso/connections", nil); len(d["connections"].([]any)) != 0 {
		t.Fatalf("client admin sees other organizations' or disabled connections: %v", d)
	}
}
