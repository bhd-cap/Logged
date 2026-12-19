package auth

import (
	"context"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/bhd-cap/logged/internal/auth/oidctest"
)

func TestOIDCCodeFlow(t *testing.T) {
	idp := oidctest.New("logged", "s3cret")
	defer idp.Close()
	o := &OIDC{Issuer: idp.URL + "/", ClientID: "logged", ClientSecret: "s3cret", RedirectURL: "https://logged.test/auth/sso/callback"}
	ctx := context.Background()
	f := NewFlow("okta-acme", "/t/acme")
	au, err := o.AuthURL(ctx, f, "pat@acme.example", url.Values{"hd": {"acme.example"}})
	if err != nil {
		t.Fatal(err)
	}
	q, _ := url.Parse(au)
	if q.Query().Get("code_challenge_method") != "S256" || q.Query().Get("login_hint") != "pat@acme.example" || q.Query().Get("hd") != "acme.example" ||
		q.Query().Get("scope") != "openid email profile" {
		t.Fatalf("authorize url %s", au)
	}
	idp.Claims = map[string]any{"email": "Pat@Acme.example", "email_verified": true, "name": "Pat", "groups": []string{"Logged-Analysts"}}
	cb, err := idp.Authorize(au)
	if err != nil {
		t.Fatal(err)
	}
	cq, _ := url.Parse(cb)
	id, err := o.Exchange(ctx, cq.Query().Get("code"), f)
	if err != nil {
		t.Fatal(err)
	}
	if id.Subject != "user-1" || id.Email != "pat@acme.example" || id.EmailVerified == nil || !*id.EmailVerified || len(id.Groups) != 1 {
		t.Fatalf("identity %+v", id)
	}
	// the code is single-use and the verifier must match
	if _, err := o.Exchange(ctx, cq.Query().Get("code"), f); err == nil {
		t.Fatal("code reused")
	}
	cb2, _ := idp.Authorize(au)
	cq2, _ := url.Parse(cb2)
	bad := f
	bad.Verifier = "something-else"
	if _, err := o.Exchange(ctx, cq2.Query().Get("code"), bad); err == nil || !strings.Contains(err.Error(), "PKCE") {
		t.Fatalf("wrong verifier: %v", err)
	}
	expired := f
	expired.Exp = time.Now().Add(-time.Minute).Unix()
	if _, err := o.Exchange(ctx, "x", expired); err == nil {
		t.Fatal("expired flow accepted")
	}
}

func TestOIDCValidateRejects(t *testing.T) {
	idp := oidctest.New("logged", "s3cret")
	defer idp.Close()
	o := &OIDC{Issuer: idp.URL, ClientID: "logged", ClientSecret: "s3cret"}
	ctx := context.Background()
	if _, err := o.Validate(ctx, idp.Token("n1", nil), "n1"); err != nil {
		t.Fatalf("good token: %v", err)
	}
	for name, tok := range map[string]string{
		"nonce":    idp.Token("other", nil),
		"audience": idp.Token("n1", map[string]any{"aud": "someone-else"}),
		"issuer":   idp.Token("n1", map[string]any{"iss": "https://evil.example"}),
		"expired":  idp.Token("n1", map[string]any{"exp": time.Now().Add(-time.Hour).Unix()}),
		"subject":  idp.Token("n1", map[string]any{"sub": ""}),
	} {
		if _, err := o.Validate(ctx, tok, "n1"); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// a token signed by a different key
	other := oidctest.New("logged", "s3cret")
	defer other.Close()
	if _, err := o.Validate(ctx, other.Token("n1", map[string]any{"iss": idp.URL}), "n1"); err == nil {
		t.Error("foreign signature accepted")
	}
	// discovery that names a different issuer is refused
	if _, err := (&OIDC{Issuer: idp.URL + "/tenant", ClientID: "logged"}).Discover(ctx); err == nil {
		t.Error("issuer mismatch accepted")
	}
}
