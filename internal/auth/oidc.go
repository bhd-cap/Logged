package auth

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

// GoogleIssuer is Google's OpenID Connect issuer.
const GoogleIssuer = "https://accounts.google.com"

// OIDC is a generic OpenID Connect client (authorization code + PKCE) for
// Google, Okta and any standards-compliant provider. Endpoints come from the
// issuer's discovery document.
type OIDC struct {
	Issuer       string
	ClientID     string
	ClientSecret string
	RedirectURL  string
	Scopes       []string // defaults to openid email profile
	HTTP         *http.Client

	mu      sync.RWMutex
	disc    *oidcDiscovery
	discAt  time.Time
	keys    map[string]any // kid -> *rsa.PublicKey | *ecdsa.PublicKey
	keysAt  time.Time
	keysTry time.Time
}

type oidcDiscovery struct {
	Issuer   string `json:"issuer"`
	AuthURL  string `json:"authorization_endpoint"`
	TokenURL string `json:"token_endpoint"`
	JWKSURL  string `json:"jwks_uri"`
}

// OIDCIdentity is a verified sign-in.
type OIDCIdentity struct {
	Issuer        string
	Subject       string
	Email         string
	EmailVerified *bool
	Name          string
	HostedDomain  string // Google Workspace domain (hd); empty for consumer accounts
	Groups        []string
}

func (o *OIDC) client() *http.Client {
	if o.HTTP != nil {
		return o.HTTP
	}
	return &http.Client{Timeout: 15 * time.Second}
}

func (o *OIDC) issuer() string { return strings.TrimRight(o.Issuer, "/") }

// Discover loads (and caches for an hour) the provider's configuration.
func (o *OIDC) Discover(ctx context.Context) (*oidcDiscovery, error) {
	o.mu.RLock()
	d, at := o.disc, o.discAt
	o.mu.RUnlock()
	if d != nil && time.Since(at) < time.Hour {
		return d, nil
	}
	var nd oidcDiscovery
	if err := o.getJSON(ctx, o.issuer()+"/.well-known/openid-configuration", &nd); err != nil {
		if d != nil {
			return d, nil // keep working on the last good copy
		}
		return nil, fmt.Errorf("couldn't read the sign-in provider's configuration from %s: %w", o.issuer(), err)
	}
	if strings.TrimRight(nd.Issuer, "/") != o.issuer() {
		return nil, fmt.Errorf("the provider calls itself %q, not %q; check the issuer URL", nd.Issuer, o.issuer())
	}
	if nd.AuthURL == "" || nd.TokenURL == "" || nd.JWKSURL == "" {
		return nil, errors.New("the provider's configuration is missing endpoints")
	}
	o.mu.Lock()
	o.disc, o.discAt = &nd, time.Now()
	o.mu.Unlock()
	return &nd, nil
}

func (o *OIDC) getJSON(ctx context.Context, u string, out any) error {
	req, err := http.NewRequestWithContext(ctx, "GET", u, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	resp, err := o.client().Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(out)
}

// NewFlow starts a sign-in: state, nonce and PKCE verifier.
func NewFlow(conn, returnTo string) Flow {
	return Flow{State: RandomString(24), Nonce: RandomString(24), Verifier: RandomString(48), Return: SafeReturn(returnTo),
		Exp: time.Now().Add(10 * time.Minute).Unix(), Conn: conn}
}

// AuthURL builds the redirect to the provider. extra adds provider-specific
// parameters (Google: hd, prompt).
func (o *OIDC) AuthURL(ctx context.Context, f Flow, loginHint string, extra url.Values) (string, error) {
	d, err := o.Discover(ctx)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256([]byte(f.Verifier))
	q := url.Values{
		"client_id": {o.ClientID}, "response_type": {"code"}, "redirect_uri": {o.RedirectURL},
		"scope": {strings.Join(o.scopes(), " ")}, "state": {f.State}, "nonce": {f.Nonce},
		"code_challenge": {base64.RawURLEncoding.EncodeToString(sum[:])}, "code_challenge_method": {"S256"},
	}
	if loginHint != "" {
		q.Set("login_hint", loginHint)
	}
	for k, vs := range extra {
		q[k] = vs
	}
	sep := "?"
	if strings.Contains(d.AuthURL, "?") {
		sep = "&"
	}
	return d.AuthURL + sep + q.Encode(), nil
}

func (o *OIDC) scopes() []string {
	if len(o.Scopes) > 0 {
		return o.Scopes
	}
	return []string{"openid", "email", "profile"}
}

// Exchange redeems the code and validates the ID token.
func (o *OIDC) Exchange(ctx context.Context, code string, f Flow) (*OIDCIdentity, error) {
	if time.Now().Unix() > f.Exp {
		return nil, errors.New("sign-in took too long, try again")
	}
	d, err := o.Discover(ctx)
	if err != nil {
		return nil, err
	}
	form := url.Values{"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {o.RedirectURL},
		"code_verifier": {f.Verifier}, "client_id": {o.ClientID}, "client_secret": {o.ClientSecret}}
	req, _ := http.NewRequestWithContext(ctx, "POST", d.TokenURL, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	resp, err := o.client().Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	var tr struct {
		IDToken string `json:"id_token"`
		Error   string `json:"error"`
		Desc    string `json:"error_description"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&tr); err != nil {
		return nil, fmt.Errorf("token exchange failed: HTTP %d", resp.StatusCode)
	}
	if tr.IDToken == "" {
		return nil, fmt.Errorf("token exchange failed: %s", firstLine(firstNonEmpty(tr.Desc, tr.Error, http.StatusText(resp.StatusCode))))
	}
	return o.Validate(ctx, tr.IDToken, f.Nonce)
}

type oidcClaims struct {
	Email         string `json:"email"`
	EmailVerified any    `json:"email_verified"` // bool, or "true"/"false" from some providers
	Name          string `json:"name"`
	PreferredName string `json:"preferred_username"`
	HD            string `json:"hd"`
	Nonce         string `json:"nonce"`
	Groups        any    `json:"groups"`
	jwt.RegisteredClaims
}

// Validate checks signature, issuer, audience, expiry and nonce.
func (o *OIDC) Validate(ctx context.Context, raw, nonce string) (*OIDCIdentity, error) {
	var c oidcClaims
	_, err := jwt.ParseWithClaims(raw, &c, func(t *jwt.Token) (any, error) {
		switch t.Method.Alg() {
		case "RS256", "RS384", "RS512", "ES256", "ES384", "ES512", "PS256":
		default:
			return nil, fmt.Errorf("unexpected alg %s", t.Method.Alg())
		}
		kid, _ := t.Header["kid"].(string)
		return o.key(ctx, kid)
	}, jwt.WithAudience(o.ClientID), jwt.WithExpirationRequired(), jwt.WithLeeway(2*time.Minute), jwt.WithIssuedAt())
	if err != nil {
		return nil, fmt.Errorf("invalid id token: %w", err)
	}
	if iss := strings.TrimRight(c.Issuer, "/"); iss != o.issuer() && !(o.issuer() == GoogleIssuer && iss == "accounts.google.com") {
		return nil, fmt.Errorf("unexpected issuer %q", c.Issuer)
	}
	if c.Subject == "" {
		return nil, errors.New("id token has no subject")
	}
	if nonce == "" || c.Nonce != nonce {
		return nil, errors.New("nonce mismatch")
	}
	id := &OIDCIdentity{Issuer: o.issuer(), Subject: c.Subject, Email: strings.ToLower(strings.TrimSpace(c.Email)),
		Name: firstNonEmpty(c.Name, c.PreferredName), HostedDomain: strings.ToLower(c.HD), Groups: claimStrings(c.Groups)}
	switch v := c.EmailVerified.(type) {
	case bool:
		id.EmailVerified = &v
	case string:
		b := strings.EqualFold(v, "true")
		id.EmailVerified = &b
	}
	return id, nil
}

func claimStrings(v any) []string {
	switch x := v.(type) {
	case string:
		return []string{x}
	case []any:
		var out []string
		for _, e := range x {
			if s, ok := e.(string); ok {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}

func (o *OIDC) key(ctx context.Context, kid string) (any, error) {
	o.mu.RLock()
	k, ok := o.keys[kid]
	fresh := time.Since(o.keysAt) < time.Hour
	tried := time.Since(o.keysTry) < 30*time.Second
	o.mu.RUnlock()
	if ok && fresh {
		return k, nil
	}
	if !ok && tried {
		return nil, errors.New("unknown signing key")
	}
	if err := o.fetchKeys(ctx); err != nil {
		if ok {
			return k, nil
		}
		return nil, err
	}
	o.mu.RLock()
	defer o.mu.RUnlock()
	if k, ok := o.keys[kid]; ok {
		return k, nil
	}
	if kid == "" && len(o.keys) == 1 { // a provider with a single unnamed key
		for _, k := range o.keys {
			return k, nil
		}
	}
	return nil, errors.New("unknown signing key")
}

func (o *OIDC) fetchKeys(ctx context.Context) error {
	o.mu.Lock()
	o.keysTry = time.Now()
	o.mu.Unlock()
	d, err := o.Discover(ctx)
	if err != nil {
		return err
	}
	var set struct {
		Keys []struct {
			Kid string `json:"kid"`
			Kty string `json:"kty"`
			Use string `json:"use"`
			N   string `json:"n"`
			E   string `json:"e"`
			Crv string `json:"crv"`
			X   string `json:"x"`
			Y   string `json:"y"`
		} `json:"keys"`
	}
	if err := o.getJSON(ctx, d.JWKSURL, &set); err != nil {
		return fmt.Errorf("signing keys: %w", err)
	}
	keys := map[string]any{}
	for _, k := range set.Keys {
		if k.Use != "" && k.Use != "sig" {
			continue
		}
		switch k.Kty {
		case "RSA":
			nb, err1 := base64.RawURLEncoding.DecodeString(k.N)
			eb, err2 := base64.RawURLEncoding.DecodeString(k.E)
			if err1 == nil && err2 == nil {
				keys[k.Kid] = &rsa.PublicKey{N: new(big.Int).SetBytes(nb), E: int(new(big.Int).SetBytes(eb).Int64())}
			}
		case "EC":
			curve := map[string]elliptic.Curve{"P-256": elliptic.P256(), "P-384": elliptic.P384(), "P-521": elliptic.P521()}[k.Crv]
			xb, err1 := base64.RawURLEncoding.DecodeString(k.X)
			yb, err2 := base64.RawURLEncoding.DecodeString(k.Y)
			if curve != nil && err1 == nil && err2 == nil {
				keys[k.Kid] = &ecdsa.PublicKey{Curve: curve, X: new(big.Int).SetBytes(xb), Y: new(big.Int).SetBytes(yb)}
			}
		}
	}
	if len(keys) == 0 {
		return errors.New("the provider published no usable signing keys")
	}
	o.mu.Lock()
	o.keys, o.keysAt = keys, time.Now()
	o.mu.Unlock()
	return nil
}
