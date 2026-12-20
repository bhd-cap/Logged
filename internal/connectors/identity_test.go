package connectors

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"github.com/bhd-cap/logged/internal/meta"
	"github.com/bhd-cap/logged/internal/parse"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/bhd-cap/logged/internal/schema"
)

func TestCrowdStrikeAlertsRoutedByCID(t *testing.T) {
	var gotFilter string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/oauth2/token":
			r.ParseForm()
			if r.Form.Get("client_id") != "cid" || r.Form.Get("client_secret") != "sec" {
				w.WriteHeader(401)
				return
			}
			json.NewEncoder(w).Encode(map[string]any{"access_token": "tok", "expires_in": 1799})
		case r.Header.Get("Authorization") != "Bearer tok":
			w.WriteHeader(401)
		case r.URL.Path == "/mssp/queries/children/v1":
			json.NewEncoder(w).Encode(map[string]any{"resources": []string{"aaa"}})
		case r.URL.Path == "/mssp/entities/children/v2":
			json.NewEncoder(w).Encode(map[string]any{"resources": []any{map[string]any{"child_cid": "AAA", "name": "Acme Corp"}}})
		case r.URL.Path == "/alerts/queries/alerts/v2":
			gotFilter = r.URL.Query().Get("filter")
			json.NewEncoder(w).Encode(map[string]any{"resources": []string{"c1", "c2"}, "meta": map[string]any{"pagination": map[string]any{"total": 2}}})
		case r.URL.Path == "/alerts/entities/alerts/v2" && r.Method == "POST":
			var b struct {
				IDs []string `json:"composite_ids"`
			}
			json.NewDecoder(r.Body).Decode(&b)
			if len(b.IDs) != 2 {
				w.WriteHeader(400)
				return
			}
			alert := func(id, cid, sev string, ts int) map[string]any {
				return map[string]any{"composite_id": id, "cid": cid, "severity_name": sev, "severity": 70, "display_name": "CredentialDumping",
					"description": "Process tried to read LSASS memory", "timestamp": fx(ts), "updated_timestamp": fx(ts + 1), "tactic": "Credential Access",
					"technique_id": "T1003", "user_name": "jdoe", "sha256": "abc", "cmdline": "procdump -ma lsass.exe", "filename": "procdump.exe",
					"device": map[string]any{"hostname": "WS-01", "local_ip": "10.1.1.5", "platform_name": "Windows"}, "status": "new", "product": "epp"}
			}
			json.NewEncoder(w).Encode(map[string]any{"resources": []any{alert("c1", "aaa", "High", 0), alert("c2", "bbb", "Critical", 3)}})
		default:
			w.WriteHeader(404)
		}
	}))
	defer srv.Close()
	s, c := run(t, "crowdstrike", "", map[string]string{"base_url": srv.URL, "client_id": "cid"}, map[string]string{"client_secret": "sec"}, map[string]string{"aaa": "acme"})
	if len(s.got["acme"]) != 1 || c.UnmappedOrgs["bbb"] == "" || !strings.HasPrefix(gotFilter, "updated_timestamp:>'") {
		t.Fatalf("routing: %v %v %q", s.got, c.UnmappedOrgs, gotFilter)
	}
	e := s.got["acme"][0]
	if e.Severity != schema.SevHigh || e.Host != "WS-01" || e.Attrs["mitre_technique"] != "T1003" || e.Attrs["org_name"] != "Acme Corp" || e.CommandLine == "" {
		t.Fatalf("event: %+v", e)
	}
	if c.Checkpoint != fxTime(4).Format(time.RFC3339Nano) {
		t.Fatalf("checkpoint %q", c.Checkpoint)
	}
}

func TestCloudflareAuditAndAccess(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer cft" {
			w.WriteHeader(403)
			return
		}
		switch {
		case r.URL.Path == "/accounts":
			json.NewEncoder(w).Encode(map[string]any{"result": []any{map[string]any{"id": "acc1", "name": "Acme"}, map[string]any{"id": "acc2", "name": "Globex"}}})
		case strings.HasSuffix(r.URL.Path, "/audit_logs"):
			acct := strings.Split(r.URL.Path, "/")[2]
			json.NewEncoder(w).Encode(map[string]any{"result": []any{map[string]any{"id": "a1", "when": fx(1),
				"action": map[string]any{"type": "create", "result": true}, "actor": map[string]any{"email": "admin@" + acct + ".example", "ip": "198.51.100.4", "type": "user"},
				"resource": map[string]any{"type": "API_Token", "id": "t1"}}}})
		case strings.HasSuffix(r.URL.Path, "/access/logs/access_requests"):
			if strings.Contains(r.URL.Path, "acc2") {
				w.WriteHeader(403) // no Zero Trust on this account
				return
			}
			json.NewEncoder(w).Encode(map[string]any{"result": []any{
				map[string]any{"user_email": "pat@acme.example", "ip_address": "203.0.113.9", "app_domain": "wiki.acme.example", "allowed": false, "created_at": fx(2), "country": "nl", "action": "login"},
			}})
		default:
			w.WriteHeader(404)
		}
	}))
	defer srv.Close()
	s, c := run(t, "cloudflare", "", map[string]string{"base_url": srv.URL}, map[string]string{"api_token": "cft"}, map[string]string{"acc1": "acme", "acc2": "globex"})
	if c.LastError != "" || len(s.got["acme"]) != 2 || len(s.got["globex"]) != 1 {
		t.Fatalf("cloudflare: %q %v", c.LastError, s.got)
	}
	var access, audit schema.Event
	for _, e := range s.got["acme"] {
		if e.Category == schema.CatAuthentication {
			access = e
		} else {
			audit = e
		}
	}
	if access.Outcome != schema.OutcomeFailure || access.SrcCountry != "NL" || access.Application != "wiki.acme.example" {
		t.Fatalf("access: %+v", access)
	}
	if audit.Severity != schema.SevMedium || audit.User != "admin@acc1.example" { // API token created
		t.Fatalf("audit: %+v", audit)
	}
	var cp map[string]time.Time
	json.Unmarshal([]byte(c.Checkpoint), &cp)
	if !cp["audit:acc1"].Equal(fxTime(1)) || !cp["access:acc1"].Equal(fxTime(2)) {
		t.Fatalf("checkpoint %s", c.Checkpoint)
	}
}

func TestDuoSignatureAndLogs(t *testing.T) {
	// Duo's documented example request and signature.
	params := url.Values{"realname": {"First Last"}, "username": {"root"}}
	got := duoSign("DIWJ8X6AEYOR5OMC6TQ1", "Zh5eGmUq9zpfQnyUIu5OL9iWoMMv5ZNmk3zLJ4Ep", "POST", "api-xxxxxxxx.duosecurity.com", "/accounts/v1/account/list", params, "Tue, 21 Aug 2012 17:29:18 -0000")
	if got != "Basic RElXSjhYNkFFWU9SNU9NQzZUUTE6MmQ5N2Q2MTY2MzE5NzgxYjVhM2EwN2FmMzlkMzY2ZjQ5MTIzNGVkYw==" {
		t.Fatalf("signature %s", got)
	}
	var pages int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.Header.Get("Authorization"), "Basic ") || r.Header.Get("Date") == "" {
			w.WriteHeader(401)
			return
		}
		// verify the signature the way Duo does
		host := r.Host
		want := duoSign("ik", "sk", r.Method, host, r.URL.Path, r.URL.Query(), r.Header.Get("Date"))
		if r.Header.Get("Authorization") != want {
			w.WriteHeader(401)
			io.WriteString(w, `{"stat":"FAIL","message":"Invalid signature"}`)
			return
		}
		switch r.URL.Path {
		case "/admin/v2/logs/authentication":
			pages++
			log := func(res, reason string, ts int) map[string]any {
				return map[string]any{"result": res, "reason": reason, "isotimestamp": fx(ts), "factor": "duo_push", "email": "jdoe@acme.example",
					"application": map[string]any{"name": "Microsoft 365"}, "access_device": map[string]any{"ip": "203.0.113.5", "location": map[string]any{"country": "United States"}}}
			}
			if r.URL.Query().Get("next_offset") == "" {
				json.NewEncoder(w).Encode(map[string]any{"stat": "OK", "response": map[string]any{"authlogs": []any{log("success", "user_approved", 1)},
					"metadata": map[string]any{"next_offset": []any{"1700000000000", "txid-1"}}}})
				return
			}
			json.NewEncoder(w).Encode(map[string]any{"stat": "OK", "response": map[string]any{"authlogs": []any{log("fraud", "user_marked_fraud", 2)}, "metadata": map[string]any{}}})
		case "/admin/v1/logs/administrator":
			json.NewEncoder(w).Encode(map[string]any{"stat": "OK", "response": []any{map[string]any{"action": "bypass_create", "object": "jdoe", "username": "Admin", "timestamp": fxTime(3).Unix()}}})
		default:
			w.WriteHeader(404)
		}
	}))
	defer srv.Close()
	s, c := run(t, "duo", "acme", map[string]string{"api_host": srv.URL, "integration_key": "ik"}, map[string]string{"secret_key": "sk"}, nil)
	evs := s.got["acme"]
	if c.LastError != "" || pages != 2 || len(evs) != 3 {
		t.Fatalf("duo: %q pages=%d %d", c.LastError, pages, len(evs))
	}
	if evs[1].Severity != schema.SevHigh || !evs[1].HasTag("mfa_fraud") || evs[0].Outcome != schema.OutcomeSuccess || evs[2].Severity != schema.SevMedium {
		t.Fatalf("events: %+v", evs)
	}
}

func TestGoogleWorkspaceLoginAndAdmin(t *testing.T) {
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	der, _ := x509.MarshalPKCS8PrivateKey(key)
	pemKey := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
	var srv *httptest.Server
	var calls int
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/token" {
			r.ParseForm()
			tok, err := jwt.Parse(r.Form.Get("assertion"), func(*jwt.Token) (any, error) { return &key.PublicKey, nil })
			if err != nil {
				w.WriteHeader(400)
				return
			}
			cl := tok.Claims.(jwt.MapClaims)
			if cl["sub"] != "admin@acme.example" || !strings.Contains(cl["scope"].(string), "admin.reports.audit.readonly") {
				w.WriteHeader(401)
				json.NewEncoder(w).Encode(map[string]any{"error": "unauthorized_client"})
				return
			}
			json.NewEncoder(w).Encode(map[string]any{"access_token": "gtok", "expires_in": 3600})
			return
		}
		if r.Header.Get("Authorization") != "Bearer gtok" {
			w.WriteHeader(401)
			return
		}
		calls++
		app := r.URL.Path[strings.LastIndex(r.URL.Path, "/")+1:]
		act := func(id string, ts int, name string, params ...map[string]any) map[string]any {
			return map[string]any{"id": map[string]any{"time": fx(ts), "uniqueQualifier": id}, "actor": map[string]any{"email": "pat@acme.example"}, "ipAddress": "203.0.113.20",
				"events": []any{map[string]any{"name": name, "parameters": params}}}
		}
		switch app {
		case "login":
			json.NewEncoder(w).Encode(map[string]any{"items": []any{
				act("1", 1, "login_failure", map[string]any{"name": "login_failure_type", "value": "login_failure_invalid_password"}),
				act("2", 2, "suspicious_login"),
			}})
		case "admin":
			json.NewEncoder(w).Encode(map[string]any{"items": []any{act("3", 3, "ASSIGN_ROLE", map[string]any{"name": "USER_EMAIL", "value": "eve@acme.example"})}})
		default:
			json.NewEncoder(w).Encode(map[string]any{})
		}
	}))
	defer srv.Close()
	sa, _ := json.Marshal(map[string]string{"client_email": "logged@proj.iam.gserviceaccount.com", "private_key": pemKey, "token_uri": srv.URL + "/token"})
	s, c := run(t, "google_workspace", "acme", map[string]string{"admin_email": "admin@acme.example", "api_url": srv.URL, "applications": "login,admin"}, map[string]string{"service_account": string(sa)}, nil)
	evs := s.got["acme"]
	if c.LastError != "" || len(evs) != 3 || calls != 2 {
		t.Fatalf("google: %q %d calls=%d", c.LastError, len(evs), calls)
	}
	if evs[0].Outcome != schema.OutcomeFailure || evs[0].Action != "login" || evs[1].Severity != schema.SevHigh || evs[2].Severity != schema.SevMedium || evs[2].TargetUser != "eve@acme.example" {
		t.Fatalf("events: %+v", evs)
	}
	// the next run looks back for late data but doesn't repeat what it has seen
	s2 := &sink{got: map[string][]schema.Event{}}
	rc := &Run{Conn: c, Secrets: map[string]string{"service_account": string(sa)}, HTTP: http.DefaultClient, Checkpoint: c.Checkpoint, unmapped: map[string]string{}, now: time.Now().UTC(),
		emit: func(t string, evs []schema.Event) error { _, err := s2.submit(t, evs); return err }}
	if err := (&googleWS{}).Pull(t.Context(), rc); err != nil || len(s2.got["acme"]) != 0 {
		t.Fatalf("second run repeated events: %v %d", err, len(s2.got["acme"]))
	}
}

func TestOktaSystemLogCursor(t *testing.T) {
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "SSWS otok" {
			w.WriteHeader(401)
			return
		}
		after := r.URL.Query().Get("after")
		next := func(a string) {
			w.Header().Add("Link", `<`+srv.URL+`/api/v1/logs?after=`+a+`&sortOrder=ASCENDING&limit=1000>; rel="next"`)
		}
		w.Header().Add("Link", `<`+srv.URL+r.URL.RequestURI()+`>; rel="self"`)
		switch after {
		case "":
			next("c1")
			json.NewEncoder(w).Encode([]any{
				map[string]any{"uuid": "u1", "published": fx(1), "eventType": "user.session.start", "displayMessage": "User login to Okta", "actor": map[string]any{"alternateId": "pat@acme.example"},
					"client": map[string]any{"ipAddress": "203.0.113.30", "geographicalContext": map[string]any{"country": "United States"}}, "outcome": map[string]any{"result": "FAILURE", "reason": "INVALID_CREDENTIALS"}},
				map[string]any{"uuid": "u2", "published": fx(2), "eventType": "user.mfa.factor.deactivate", "actor": map[string]any{"alternateId": "admin@acme.example"},
					"target": []any{map[string]any{"type": "User", "alternateId": "pat@acme.example"}}, "outcome": map[string]any{"result": "SUCCESS"}},
			})
		case "c1":
			next("c2")
			json.NewEncoder(w).Encode([]any{})
		default:
			w.WriteHeader(400)
		}
	}))
	defer srv.Close()
	s, c := run(t, "okta", "acme", map[string]string{"org_url": srv.URL}, map[string]string{"api_token": "otok"}, nil)
	evs := s.got["acme"]
	if c.LastError != "" || len(evs) != 2 {
		t.Fatalf("okta: %q %v", c.LastError, evs)
	}
	if evs[0].Category != schema.CatAuthentication || evs[0].Outcome != schema.OutcomeFailure || evs[0].Attrs["failure_reason"] != "INVALID_CREDENTIALS" ||
		evs[1].Severity != schema.SevMedium || evs[1].TargetUser != "pat@acme.example" {
		t.Fatalf("events: %+v", evs)
	}
	if !strings.Contains(c.Checkpoint, "after=c2") {
		t.Fatalf("cursor %q", c.Checkpoint)
	}
}

func TestEntraDirectorySync(t *testing.T) {
	var userCalls int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/oauth2/v2.0/token"):
			json.NewEncoder(w).Encode(map[string]any{"access_token": "gt", "expires_in": 3600})
		case r.URL.Path == "/v1.0/directoryRoles":
			json.NewEncoder(w).Encode(map[string]any{"value": []any{
				map[string]any{"displayName": "Global Administrator", "members": []any{map[string]any{"@odata.type": "#microsoft.graph.user", "id": "u-admin"}, map[string]any{"@odata.type": "#microsoft.graph.servicePrincipal", "id": "sp-1"}}},
				map[string]any{"displayName": "Directory Readers", "members": []any{map[string]any{"@odata.type": "#microsoft.graph.user", "id": "u-pat"}}},
			}})
		case r.URL.Path == "/v1.0/users":
			userCalls++
			if strings.Contains(r.URL.Query().Get("$select"), "signInActivity") {
				w.WriteHeader(403) // no Entra ID P1
				io.WriteString(w, `{"error":{"code":"Authentication_RequestFromNonPremiumTenantOrB2CTenant"}}`)
				return
			}
			if r.URL.Query().Get("page") == "" {
				json.NewEncoder(w).Encode(map[string]any{"value": []any{
					map[string]any{"id": "u-admin", "userPrincipalName": "admin@acme.example", "accountEnabled": true, "userType": "Member"},
				}, "@odata.nextLink": "http://" + r.Host + "/v1.0/users?page=2&$select=id"})
				return
			}
			json.NewEncoder(w).Encode(map[string]any{"value": []any{
				map[string]any{"id": "u-pat", "userPrincipalName": "pat@acme.example", "mail": "pat@acme.example", "accountEnabled": false, "userType": "Guest"},
			}})
		default:
			w.WriteHeader(404)
		}
	}))
	defer srv.Close()
	m := meta.New(meta.NewMemDocs(), "k")
	c := &meta.Connector{Type: "entra_id", Name: "e", Enabled: true, TenantID: "acme",
		Config: map[string]string{"directory_id": "TID-1", "graph_url": srv.URL, "login_url": srv.URL, "collect": "directory", "client_id": "cid"}}
	_ = m.SetConnectorSecrets(c, map[string]string{"client_secret": "s"})
	_ = m.PutConnector(context.Background(), c)
	var got []meta.Identity
	var gotTenant, gotDir string
	sch := NewScheduler(m, (&sink{got: map[string][]schema.Event{}}).submit, parse.New())
	sch.Identities = func(_ context.Context, tenant, source, dir string, ids []meta.Identity) error {
		got, gotTenant, gotDir = ids, tenant, dir
		return nil
	}
	if err := sch.RunOnce(context.Background(), c); err != nil {
		t.Fatal(err)
	}
	if gotTenant != "acme" || gotDir != "tid-1" || len(got) != 2 || userCalls != 3 {
		t.Fatalf("sync: %s %s %d calls=%d", gotTenant, gotDir, len(got), userCalls)
	}
	if !got[0].Privileged || got[0].PrivilegedVia[0] != "Global Administrator" || got[1].Privileged || got[1].Enabled || got[1].Kind != "guest" {
		t.Fatalf("accounts: %+v", got)
	}
	// the next run within six hours doesn't sync again
	cur, _ := m.GetConnector(context.Background(), meta.AllScope, c.ID)
	got = nil
	if err := sch.RunOnce(context.Background(), cur); err != nil || got != nil {
		t.Fatalf("second run synced again: %v %d", err, len(got))
	}
}
