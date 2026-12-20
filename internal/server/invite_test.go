package server

import (
	"encoding/json"
	"net/http"
	"net/http/cookiejar"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bhd-cap/logged/internal/auth"
	"github.com/bhd-cap/logged/internal/mailer"
)

type mailbox struct {
	mu   sync.Mutex
	msgs []mailer.Message
	cfgs []mailer.Config
}

func (m *mailbox) hook(c mailer.Config, msg mailer.Message) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.cfgs, m.msgs = append(m.cfgs, c), append(m.msgs, msg)
	return nil
}

func (m *mailbox) last() mailer.Message {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.msgs[len(m.msgs)-1]
}

func linkToken(t *testing.T, s string) string {
	t.Helper()
	i := strings.Index(s, "/invite#")
	if i < 0 {
		t.Fatalf("no invite link in %q", s)
	}
	tok := s[i+len("/invite#"):]
	if j := strings.IndexAny(tok, " \n\"<"); j >= 0 {
		tok = tok[:j]
	}
	return tok
}

func TestEmailSettingsAndInviteFlow(t *testing.T) {
	e := setup(t)
	box := &mailbox{}
	e.s.MailHook = box.hook
	e.s.loginLimit = auth.NewLimiter(100, time.Minute) // every request here comes from one address
	admin := e.login("admin@bh.test")
	tadmin := e.login("tadmin@acme.test")

	// without email set up the admin gets the link to pass on
	code, d := admin.do("POST", "/api/v1/users", map[string]any{"email": "first@acme.test", "role": "tenant_analyst", "tenant_id": "acme"})
	if code != 201 {
		t.Fatalf("create: %d %v", code, d)
	}
	inv := d["invite"].(map[string]any)
	if inv["sent"] != false || inv["link"] == nil || inv["sign_in"] != "local" {
		t.Fatalf("unsent invite should carry the link: %v", inv)
	}

	// only BlackHawk admins configure email; secrets are never echoed
	if code, _ := tadmin.do("GET", "/api/v1/settings/email", nil); code != 403 {
		t.Fatalf("tenant admin read email settings: %d", code)
	}
	smtp := map[string]any{"provider": "smtp", "host": "smtp.example.com", "port": 587, "from": "soc@example.com", "username": "soc@example.com", "password": "hunter2-secret"}
	code, d = admin.do("PUT", "/api/v1/settings/email", smtp)
	if code != 200 || d["configured"] != true || d["password_set"] != true {
		t.Fatalf("put email: %d %v", code, d)
	}
	if _, d = admin.do("GET", "/api/v1/settings/email", nil); strings.Contains(toJSON(d), "hunter2") {
		t.Fatalf("password echoed: %v", d)
	}
	delete(smtp, "password") // saving again keeps the stored password
	smtp["from_name"] = "BlackHawk SOC"
	if code, d = admin.do("PUT", "/api/v1/settings/email", smtp); code != 200 || d["password_set"] != true {
		t.Fatalf("re-save lost the password: %d %v", code, d)
	}
	if code, d = admin.do("POST", "/api/v1/settings/email/test", map[string]any{"to": "ops@example.com"}); code != 200 || d["ok"] != true {
		t.Fatalf("test email: %d %v", code, d)
	}
	if c := box.cfgs[len(box.cfgs)-1]; c.Password != "hunter2-secret" || c.FromName != "BlackHawk SOC" {
		t.Fatalf("mailer config: %+v", c)
	}

	// a tenant admin invites into their own tenant; the email carries the link
	code, d = tadmin.do("POST", "/api/v1/users", map[string]any{"email": "Pat@Acme.test", "name": "Pat", "role": "tenant_viewer"})
	if code != 201 || d["invite"].(map[string]any)["sent"] != true || d["invite"].(map[string]any)["link"] != nil {
		t.Fatalf("invite: %d %v", code, d)
	}
	uid := d["user"].(map[string]any)["id"].(string)
	if d["user"].(map[string]any)["invite_pending"] != true || d["user"].(map[string]any)["email"] != "pat@acme.test" {
		t.Fatalf("user view: %v", d["user"])
	}
	msg := box.last()
	if msg.To[0] != "pat@acme.test" || !strings.Contains(msg.Subject, "ACME") {
		t.Fatalf("message: %+v", msg)
	}
	tok := linkToken(t, msg.Text)

	// public lookup gives the enrollment secret; reloading keeps it
	anon := &client{e: e, hc: &http.Client{}}
	code, d = anon.do("POST", "/api/v1/invites/lookup", map[string]any{"token": tok})
	if code != 200 || d["email"] != "pat@acme.test" || d["organization"] != "ACME" || d["totp_secret"] == nil {
		t.Fatalf("lookup: %d %v", code, d)
	}
	secret := d["totp_secret"].(string)
	if _, d2 := anon.do("POST", "/api/v1/invites/lookup", map[string]any{"token": tok}); d2["totp_secret"] != secret {
		t.Fatal("enrollment secret changed on reload")
	}
	if code, _ := anon.do("POST", "/api/v1/invites/lookup", map[string]any{"token": tok + "x"}); code != 404 {
		t.Fatalf("bad token lookup: %d", code)
	}

	jar, _ := cookiejar.New(nil)
	pat := &client{e: e, hc: &http.Client{Jar: jar}}
	good := auth.TOTPCode(secret, time.Now())
	for _, bad := range []map[string]any{
		{"token": tok, "password": "short", "code": good},
		{"token": tok, "password": "pat@acme.test", "code": good},
		{"token": tok, "password": "correct horse battery", "code": "000000"},
	} {
		if code, d := pat.do("POST", "/api/v1/invites/accept", bad); code != 400 {
			t.Fatalf("accept %v should fail: %d %v", bad, code, d)
		}
	}
	if code, d = pat.do("POST", "/api/v1/invites/accept", map[string]any{"token": tok, "password": "correct horse battery", "code": good}); code != 200 {
		t.Fatalf("accept: %d %v", code, d)
	}
	if code, d = pat.do("GET", "/api/v1/me", nil); code != 200 || !strings.Contains(toJSON(d), "pat@acme.test") {
		t.Fatalf("session after accept: %d %v", code, d)
	}
	if code, _ := anon.do("POST", "/api/v1/invites/lookup", map[string]any{"token": tok}); code != 404 {
		t.Fatalf("used invitation still valid: %d", code)
	}
	_, d = admin.do("GET", "/api/v1/users", nil)
	for _, u := range d["users"].([]any) {
		if u := u.(map[string]any); u["id"] == uid && (u["mfa"] != true || u["has_password"] != true || u["invite_pending"] == true) {
			t.Fatalf("accepted user view: %v", u)
		}
	}
	if s := toJSON(d); strings.Contains(s, "totp") || strings.Contains(s, "password_hash") || strings.Contains(s, "invite_hash") {
		t.Fatalf("users list leaks secrets: %s", s)
	}

	// local sign-in now needs the code, and a code works only once
	login := &client{e: e, hc: &http.Client{}}
	if code, d = login.do("POST", "/auth/local", map[string]any{"email": "pat@acme.test", "password": "correct horse battery"}); code != 401 || d["mfa_required"] != true {
		t.Fatalf("login without code: %d %v", code, d)
	}
	if code, d = login.do("POST", "/auth/local", map[string]any{"email": "pat@acme.test", "password": "correct horse battery", "code": good}); code != 401 || d["mfa_required"] != true {
		t.Fatalf("replayed code accepted: %d %v", code, d)
	}
	next := auth.TOTPCode(secret, time.Now().Add(30*time.Second))
	if code, d = login.do("POST", "/auth/local", map[string]any{"email": "pat@acme.test", "password": "correct horse battery", "code": next}); code != 200 {
		t.Fatalf("login with code: %d %v", code, d)
	}

	// resend: only within the admin's reach; the old link stops working
	other := e.login("viewer@acme.test")
	if code, _ := other.do("POST", "/api/v1/users/"+uid+"/invite", nil); code != 403 {
		t.Fatalf("viewer resent invite: %d", code)
	}
	if code, d = tadmin.do("POST", "/api/v1/users/"+uid+"/invite", nil); code != 200 || d["invite"].(map[string]any)["sent"] != true {
		t.Fatalf("resend: %d %v", code, d)
	}
	tok2 := linkToken(t, box.last().Text)
	if tok2 == tok {
		t.Fatal("resend reused the token")
	}
	if code, _ := tadmin.do("POST", "/api/v1/users/"+uid+"/invite", map[string]any{"sign_in": "entra"}); code != 400 {
		t.Fatalf("entra invite without Entra set up: %d", code)
	}

	// direct passwords are for BlackHawk admins (break-glass) only
	if code, _ := tadmin.do("POST", "/api/v1/users", map[string]any{"email": "bg@acme.test", "role": "tenant_viewer", "password": "a long enough password"}); code != 403 {
		t.Fatalf("tenant admin set a password: %d", code)
	}
	if code, d = admin.do("POST", "/api/v1/users", map[string]any{"email": "breakglass@bh.test", "role": "mssp_admin", "password": "a long enough password!"}); code != 201 || d["invite"] != nil {
		t.Fatalf("break-glass create: %d %v", code, d)
	}
	if code, _ := admin.do("POST", "/api/v1/users", map[string]any{"email": "not an email", "role": "tenant_viewer", "tenant_id": "acme"}); code != 400 {
		t.Fatalf("bad email accepted: %d", code)
	}
}

func TestPasswordProblem(t *testing.T) {
	for pw, ok := range map[string]bool{"short": false, "jordan-rocks-2026": false, "correct horse battery": true, strings.Repeat("x", 201): false} {
		if got := passwordProblem(pw, "jordan@example.com") == ""; got != ok {
			t.Errorf("%q: ok=%v", pw, got)
		}
	}
}

func toJSON(v any) string { b, _ := json.Marshal(v); return string(b) }
