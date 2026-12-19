package auth

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/bhd-cap/logged/internal/meta"
)

func TestRolesAndScopes(t *testing.T) {
	admin := NewUserPrincipal(&meta.User{ID: "1", Role: meta.RoleMSSPAdmin})
	viewer := NewUserPrincipal(&meta.User{ID: "2", Role: meta.RoleTenantViewer, TenantID: "acme"})
	restricted := NewUserPrincipal(&meta.User{ID: "3", Role: meta.RoleMSSPAnalyst, TenantAccess: []string{"acme"}})
	if !admin.Has(PermTenantsWrite) || viewer.Has(PermEventsRead) || !viewer.Has(PermDashboards) || restricted.Has(PermTenantsWrite) {
		t.Fatal("perm matrix")
	}
	if !admin.CanAccessTenant("x") || viewer.CanAccessTenant("globex") || !viewer.CanAccessTenant("acme") || restricted.CanAccessTenant("globex") {
		t.Fatal("tenant access")
	}
	if _, _, ok := viewer.Resolve("all", nil); ok {
		t.Fatal("tenant user resolved all")
	}
	ms, ss, ok := restricted.Resolve("all", nil)
	if !ok || ms.All || len(ss.Tenants) != 1 || ss.Tenants[0] != "acme" {
		t.Fatal("restricted all should narrow")
	}
	key := NewKeyPrincipal(&meta.APIKey{ID: "k", TenantID: "acme", Scopes: []string{meta.ScopeRead, meta.ScopeAdmin}})
	if !key.Has(PermEventsRead) || key.Has(PermRulesWrite) || key.Has(PermTenantsWrite) || key.CanAccessTenant("globex") {
		t.Fatal("tenant key perms")
	}
	if RoleFromAppRoles([]string{"Logged.Tenant.Viewer", "Logged.MSSP.Admin"}, false) != meta.RoleTenantViewer {
		t.Fatal("client directory must not get provider roles")
	}
	if RoleFromAppRoles([]string{"logged.mssp.analyst", "Logged.MSSP.Admin"}, true) != meta.RoleMSSPAdmin {
		t.Fatal("highest provider role")
	}
}

func TestSessions(t *testing.T) {
	s := NewSessions("secret", true)
	tok, _, err := s.Issue("u1", 3)
	if err != nil {
		t.Fatal(err)
	}
	if id, tv, err := s.Verify(tok); err != nil || id != "u1" || tv != 3 {
		t.Fatalf("%v %v %v", id, tv, err)
	}
	if _, _, err := NewSessions("other", true).Verify(tok); err == nil {
		t.Fatal("foreign key accepted")
	}
	signed, _ := s.Sign(Flow{State: "abc"})
	var f Flow
	if err := s.Unsign(signed, &f); err != nil || f.State != "abc" {
		t.Fatal("sign/unsign")
	}
	if err := s.Unsign(signed[:len(signed)-2]+"xx", &f); err == nil {
		t.Fatal("tampered flow accepted")
	}
	for in, want := range map[string]string{"/t/acme": "/t/acme", "//evil.com": "/", "https://evil.com": "/", "/\\evil": "/", "": "/"} {
		if SafeReturn(in) != want {
			t.Errorf("SafeReturn(%q)", in)
		}
	}
	l := NewLimiter(3, time.Minute)
	for i := 0; i < 3; i++ {
		if !l.Allow("ip") {
			t.Fatal("limiter early")
		}
	}
	if l.Allow("ip") {
		t.Fatal("limiter should block")
	}
}

// A fake Entra authority with JWKS + token endpoint.
func TestEntraValidation(t *testing.T) {
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	var authority string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/discovery/v2.0/keys") {
			json.NewEncoder(w).Encode(map[string]any{"keys": []any{map[string]any{"kid": "k1", "kty": "RSA",
				"n": base64.RawURLEncoding.EncodeToString(key.N.Bytes()), "e": base64.RawURLEncoding.EncodeToString(big.NewInt(int64(key.E)).Bytes())}}})
		}
	}))
	defer srv.Close()
	authority = srv.URL
	e := NewEntra(EntraConfig{ClientID: "app-id", ClientSecret: "x", RedirectURL: "https://l/cb", ProviderTenantID: "bh-tid", Authority: authority})
	mk := func(tid, iss, aud, nonce string, exp time.Duration) string {
		c := jwt.MapClaims{"tid": tid, "oid": "oid-1", "preferred_username": "Jane@Client.com", "name": "Jane", "nonce": nonce,
			"iss": iss, "aud": aud, "exp": time.Now().Add(exp).Unix(), "iat": time.Now().Unix(), "roles": []string{"Logged.Tenant.Admin"}}
		tok := jwt.NewWithClaims(jwt.SigningMethodRS256, c)
		tok.Header["kid"] = "k1"
		s, _ := tok.SignedString(key)
		return s
	}
	ctx := context.Background()
	id, err := e.Validate(ctx, mk("client-tid", authority+"/client-tid/v2.0", "app-id", "n1", time.Hour), "n1")
	if err != nil || id.Provider || id.TID != "client-tid" || id.Email != "jane@client.com" {
		t.Fatalf("%+v %v", id, err)
	}
	if id, err := e.Validate(ctx, mk("bh-tid", authority+"/bh-tid/v2.0", "app-id", "", time.Hour), ""); err != nil || !id.Provider {
		t.Fatal("provider identity")
	}
	bad := map[string]string{
		"wrong issuer tenant": mk("client-tid", authority+"/other-tid/v2.0", "app-id", "n1", time.Hour),
		"wrong audience":      mk("client-tid", authority+"/client-tid/v2.0", "other-app", "n1", time.Hour),
		"expired":             mk("client-tid", authority+"/client-tid/v2.0", "app-id", "n1", -time.Hour),
		"nonce":               mk("client-tid", authority+"/client-tid/v2.0", "app-id", "zzz", time.Hour),
	}
	for name, tok := range bad {
		if _, err := e.Validate(ctx, tok, "n1"); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	// Token signed by another key
	other, _ := rsa.GenerateKey(rand.Reader, 2048)
	tok := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims{"tid": "client-tid", "oid": "o", "iss": authority + "/client-tid/v2.0", "aud": "app-id", "exp": time.Now().Add(time.Hour).Unix()})
	tok.Header["kid"] = "k1"
	s, _ := tok.SignedString(other)
	if _, err := e.Validate(ctx, s, ""); err == nil {
		t.Fatal("forged signature accepted")
	}
	u, f := e.AuthURL("/t/acme", "jane@client.com", "")
	if !strings.Contains(u, "/organizations/oauth2/v2.0/authorize") || !strings.Contains(u, "code_challenge_method=S256") || f.Return != "/t/acme" {
		t.Fatal(u)
	}
}
