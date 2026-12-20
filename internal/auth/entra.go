package auth

import (
	"context"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

// EntraConfig configures Microsoft Entra ID sign-in.
//
// One multi-tenant app registration (owned by the provider's directory)
// serves both provider staff and client users:
//   - tid == ProviderTenantID           → provider staff (mssp_* roles)
//   - tid mapped on a Logged tenant     → that client's users (tenant_* roles)
//   - anything else                     → rejected
type EntraConfig struct {
	ClientID         string
	ClientSecret     string
	RedirectURL      string // https://logged.example.com/auth/callback
	ProviderTenantID string // BlackHawk's directory id
	Authority        string // https://login.microsoftonline.com
}

// Enabled reports whether Entra sign-in is configured.
func (c EntraConfig) Enabled() bool {
	return c.ClientID != "" && c.ClientSecret != "" && c.RedirectURL != ""
}

// Identity is a verified Entra identity.
type Identity struct {
	OID      string
	TID      string
	Email    string
	Name     string
	Roles    []string
	Groups   []string
	Provider bool
}

// Entra implements the OIDC authorization-code + PKCE flow and ID token validation.
type Entra struct {
	Cfg  EntraConfig
	HTTP *http.Client

	mu      sync.RWMutex
	keys    map[string]*rsa.PublicKey
	fetched time.Time
}

// NewEntra returns an Entra client.
func NewEntra(cfg EntraConfig) *Entra {
	if cfg.Authority == "" {
		cfg.Authority = "https://login.microsoftonline.com"
	}
	cfg.Authority = strings.TrimRight(cfg.Authority, "/")
	return &Entra{Cfg: cfg, HTTP: &http.Client{Timeout: 15 * time.Second}, keys: map[string]*rsa.PublicKey{}}
}

// Flow is the state kept (signed) in a short-lived cookie between login and callback.
type Flow struct {
	State    string `json:"s"`
	Nonce    string `json:"n"`
	Verifier string `json:"v"`
	Return   string `json:"r"`
	Exp      int64  `json:"e"`
	Conn     string `json:"c,omitempty"` // single sign-on connection (OIDC flows)
}

// AuthURL builds the authorize redirect and the flow state.
func (e *Entra) AuthURL(returnTo, loginHint, domainHint string) (string, Flow) {
	f := Flow{State: RandomString(24), Nonce: RandomString(24), Verifier: RandomString(48), Return: SafeReturn(returnTo), Exp: time.Now().Add(10 * time.Minute).Unix()}
	sum := sha256.Sum256([]byte(f.Verifier))
	q := url.Values{
		"client_id":             {e.Cfg.ClientID},
		"response_type":         {"code"},
		"redirect_uri":          {e.Cfg.RedirectURL},
		"response_mode":         {"query"},
		"scope":                 {"openid profile email"},
		"state":                 {f.State},
		"nonce":                 {f.Nonce},
		"code_challenge":        {base64.RawURLEncoding.EncodeToString(sum[:])},
		"code_challenge_method": {"S256"},
		"prompt":                {"select_account"},
	}
	if loginHint != "" {
		q.Set("login_hint", loginHint)
	}
	if domainHint != "" {
		q.Set("domain_hint", domainHint)
	}
	return e.Cfg.Authority + "/organizations/oauth2/v2.0/authorize?" + q.Encode(), f
}

// SafeReturn only allows same-site relative paths.
func SafeReturn(p string) string {
	if p == "" || !strings.HasPrefix(p, "/") || strings.HasPrefix(p, "//") || strings.HasPrefix(p, "/\\") || strings.ContainsAny(p, "\r\n") {
		return "/"
	}
	return p
}

// Exchange redeems the code and validates the ID token.
func (e *Entra) Exchange(ctx context.Context, code string, f Flow) (*Identity, error) {
	if time.Now().Unix() > f.Exp {
		return nil, errors.New("sign-in took too long, try again")
	}
	form := url.Values{
		"client_id": {e.Cfg.ClientID}, "client_secret": {e.Cfg.ClientSecret}, "grant_type": {"authorization_code"},
		"code": {code}, "redirect_uri": {e.Cfg.RedirectURL}, "code_verifier": {f.Verifier}, "scope": {"openid profile email"},
	}
	req, _ := http.NewRequestWithContext(ctx, "POST", e.Cfg.Authority+"/organizations/oauth2/v2.0/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := e.HTTP.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	var tr struct {
		IDToken string `json:"id_token"`
		Error   string `json:"error"`
		Desc    string `json:"error_description"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&tr); err != nil {
		return nil, err
	}
	if tr.IDToken == "" {
		return nil, fmt.Errorf("token exchange failed: %s", firstLine(tr.Desc+" "+tr.Error))
	}
	return e.Validate(ctx, tr.IDToken, f.Nonce)
}

func firstLine(s string) string {
	if i := strings.IndexAny(s, "\r\n"); i > 0 {
		return s[:i]
	}
	return strings.TrimSpace(s)
}

type idClaims struct {
	TID    string   `json:"tid"`
	OID    string   `json:"oid"`
	Email  string   `json:"email"`
	UPN    string   `json:"preferred_username"`
	Name   string   `json:"name"`
	Nonce  string   `json:"nonce"`
	Roles  []string `json:"roles"`
	Groups []string `json:"groups"`
	jwt.RegisteredClaims
}

// Validate verifies signature, audience, expiry, nonce and the tenant-specific issuer.
func (e *Entra) Validate(ctx context.Context, raw, nonce string) (*Identity, error) {
	var c idClaims
	_, err := jwt.ParseWithClaims(raw, &c, func(t *jwt.Token) (any, error) {
		if t.Method.Alg() != "RS256" {
			return nil, errors.New("unexpected alg")
		}
		kid, _ := t.Header["kid"].(string)
		return e.key(ctx, kid)
	}, jwt.WithAudience(e.Cfg.ClientID), jwt.WithExpirationRequired(), jwt.WithLeeway(2*time.Minute), jwt.WithIssuedAt())
	if err != nil {
		return nil, fmt.Errorf("invalid id token: %w", err)
	}
	if c.TID == "" || c.OID == "" {
		return nil, errors.New("id token missing tid/oid")
	}
	// Multi-tenant apps: the issuer must be the token's own tenant.
	if want := e.Cfg.Authority + "/" + c.TID + "/v2.0"; c.Issuer != want {
		return nil, fmt.Errorf("unexpected issuer %q", c.Issuer)
	}
	if nonce != "" && c.Nonce != nonce {
		return nil, errors.New("nonce mismatch")
	}
	email := strings.ToLower(firstNonEmpty(c.Email, c.UPN))
	return &Identity{OID: c.OID, TID: strings.ToLower(c.TID), Email: email, Name: c.Name, Roles: c.Roles, Groups: c.Groups,
		Provider: strings.EqualFold(c.TID, e.Cfg.ProviderTenantID)}, nil
}

func firstNonEmpty(v ...string) string {
	for _, s := range v {
		if s != "" {
			return s
		}
	}
	return ""
}

func (e *Entra) key(ctx context.Context, kid string) (*rsa.PublicKey, error) {
	e.mu.RLock()
	k, ok := e.keys[kid]
	fresh := time.Since(e.fetched) < time.Hour
	last := e.fetched
	e.mu.RUnlock()
	if ok && fresh {
		return k, nil
	}
	if !ok && time.Since(last) < 30*time.Second && fresh {
		return nil, errors.New("unknown signing key")
	}
	if err := e.fetchKeys(ctx); err != nil {
		if ok {
			return k, nil
		}
		return nil, err
	}
	e.mu.RLock()
	defer e.mu.RUnlock()
	if k, ok := e.keys[kid]; ok {
		return k, nil
	}
	return nil, errors.New("unknown signing key")
}

func (e *Entra) fetchKeys(ctx context.Context) error {
	req, _ := http.NewRequestWithContext(ctx, "GET", e.Cfg.Authority+"/common/discovery/v2.0/keys", nil)
	resp, err := e.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	var set struct {
		Keys []struct {
			Kid string `json:"kid"`
			Kty string `json:"kty"`
			N   string `json:"n"`
			E   string `json:"e"`
		} `json:"keys"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&set); err != nil {
		return err
	}
	keys := map[string]*rsa.PublicKey{}
	for _, k := range set.Keys {
		if k.Kty != "RSA" {
			continue
		}
		nb, err1 := base64.RawURLEncoding.DecodeString(k.N)
		eb, err2 := base64.RawURLEncoding.DecodeString(k.E)
		if err1 != nil || err2 != nil {
			continue
		}
		keys[k.Kid] = &rsa.PublicKey{N: new(big.Int).SetBytes(nb), E: int(new(big.Int).SetBytes(eb).Int64())}
	}
	e.mu.Lock()
	e.keys, e.fetched = keys, time.Now()
	e.mu.Unlock()
	return nil
}
