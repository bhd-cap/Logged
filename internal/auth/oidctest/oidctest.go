// Package oidctest is a minimal OpenID Connect provider for tests: discovery,
// JWKS, an authorize endpoint that records requests, and a token endpoint
// that checks PKCE and issues signed ID tokens.
package oidctest

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

// Provider is a running fake IdP.
type Provider struct {
	*httptest.Server
	Key      *rsa.PrivateKey
	ClientID string
	Secret   string

	mu     sync.Mutex
	codes  map[string]grant
	Claims map[string]any // extra claims for the next token (email, groups, hd, ...)
}

type grant struct {
	nonce, challenge, redirect string
	claims                     map[string]any
}

// New starts a provider for one client.
func New(clientID, secret string) *Provider {
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	p := &Provider{Key: key, ClientID: clientID, Secret: secret, codes: map[string]grant{}, Claims: map[string]any{}}
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{"issuer": p.URL, "authorization_endpoint": p.URL + "/authorize",
			"token_endpoint": p.URL + "/token", "jwks_uri": p.URL + "/keys"})
	})
	mux.HandleFunc("/keys", func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{"keys": []any{map[string]any{"kty": "RSA", "kid": "k1", "use": "sig",
			"n": base64.RawURLEncoding.EncodeToString(key.N.Bytes()), "e": base64.RawURLEncoding.EncodeToString(big.NewInt(int64(key.E)).Bytes())}}})
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		p.mu.Lock()
		g, ok := p.codes[r.Form.Get("code")]
		delete(p.codes, r.Form.Get("code"))
		p.mu.Unlock()
		sum := sha256.Sum256([]byte(r.Form.Get("code_verifier")))
		switch {
		case !ok:
			w.WriteHeader(400)
			json.NewEncoder(w).Encode(map[string]string{"error": "invalid_grant"})
			return
		case r.Form.Get("client_id") != p.ClientID || r.Form.Get("client_secret") != p.Secret:
			w.WriteHeader(401)
			json.NewEncoder(w).Encode(map[string]string{"error": "invalid_client"})
			return
		case base64.RawURLEncoding.EncodeToString(sum[:]) != g.challenge || r.Form.Get("redirect_uri") != g.redirect:
			w.WriteHeader(400)
			json.NewEncoder(w).Encode(map[string]string{"error": "invalid_grant", "error_description": "PKCE or redirect mismatch"})
			return
		}
		json.NewEncoder(w).Encode(map[string]any{"id_token": p.Token(g.nonce, g.claims), "token_type": "Bearer"})
	})
	p.Server = httptest.NewServer(mux)
	return p
}

// Token signs an ID token with the provider's key.
func (p *Provider) Token(nonce string, claims map[string]any) string {
	now := time.Now()
	c := jwt.MapClaims{"iss": p.URL, "aud": p.ClientID, "iat": now.Unix(), "exp": now.Add(time.Hour).Unix(), "nonce": nonce, "sub": "user-1"}
	for k, v := range claims {
		c[k] = v
	}
	t := jwt.NewWithClaims(jwt.SigningMethodRS256, c)
	t.Header["kid"] = "k1"
	s, _ := t.SignedString(p.Key)
	return s
}

// Authorize plays the user signing in at the provider: it takes the
// authorize URL the app redirected to and returns the app's callback URL
// with a code, the way the browser would be sent back.
func (p *Provider) Authorize(authURL string) (string, error) {
	u, err := url.Parse(authURL)
	if err != nil {
		return "", err
	}
	q := u.Query()
	code := "code-" + q.Get("state")
	claims := map[string]any{}
	p.mu.Lock()
	for k, v := range p.Claims {
		claims[k] = v
	}
	p.codes[code] = grant{nonce: q.Get("nonce"), challenge: q.Get("code_challenge"), redirect: q.Get("redirect_uri"), claims: claims}
	p.mu.Unlock()
	cb, err := url.Parse(q.Get("redirect_uri"))
	if err != nil {
		return "", err
	}
	cq := cb.Query()
	cq.Set("code", code)
	cq.Set("state", q.Get("state"))
	cb.RawQuery = cq.Encode()
	return cb.String(), nil
}
