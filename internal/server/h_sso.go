package server

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/bhd-cap/logged/internal/auth"
	"github.com/bhd-cap/logged/internal/directory"
	"github.com/bhd-cap/logged/internal/meta"
)

// Single sign-on with Google, Okta and other OpenID Connect providers.
//
// A connection belongs to one organization (BlackHawk Data or one client)
// and owns one or more email domains. People reach it from the sign-in page
// by email ("home realm discovery"), from the "Sign in with Google" button,
// or from an invitation. Google connections share BlackHawk's Google OAuth
// app; Okta and other providers have their own app per connection.

type ssoConnection struct {
	ID          string            `json:"id"`
	Type        string            `json:"type"` // google, okta, oidc
	Name        string            `json:"name"`
	TenantID    string            `json:"tenant_id"` // "" = BlackHawk staff
	Domains     []string          `json:"domains"`
	Issuer      string            `json:"issuer,omitempty"`
	ClientID    string            `json:"client_id,omitempty"`
	SecretEnc   string            `json:"secret_enc,omitempty"`
	Scopes      string            `json:"scopes,omitempty"`
	RoleMap     map[string]string `json:"role_map,omitempty"` // provider group -> Logged role
	AllowJIT    bool              `json:"allow_jit"`
	DefaultRole string            `json:"default_role,omitempty"`
	Enabled     bool              `json:"enabled"`
	CreatedAt   time.Time         `json:"created_at"`

	// Active Directory (type "ad"): passwords are checked by the client's
	// on-site collectors with an LDAP bind to a domain controller.
	LDAP         *directory.Config `json:"ldap,omitempty"`
	CollectorIDs []string          `json:"collector_ids,omitempty"`
	MFAOptional  bool              `json:"mfa_optional,omitempty"` // default: an authenticator code is required
	// Directory sync with a read-only service account (identity source).
	SyncEnabled   bool      `json:"sync_enabled,omitempty"`
	SyncBindDN    string    `json:"sync_bind_dn,omitempty"`
	SyncSecretEnc string    `json:"sync_secret_enc,omitempty"`
	SyncVersion   int       `json:"sync_version,omitempty"`
	SyncAt        time.Time `json:"sync_at,omitzero"`
	SyncCount     int       `json:"sync_count,omitempty"`
	SyncError     string    `json:"sync_error,omitempty"`
}

type ssoSettings struct {
	GoogleClientID  string          `json:"google_client_id,omitempty"`
	GoogleSecretEnc string          `json:"google_secret_enc,omitempty"`
	Connections     []ssoConnection `json:"connections,omitempty"`
}

func (st *ssoSettings) conn(id string) *ssoConnection {
	for i := range st.Connections {
		if st.Connections[i].ID == id {
			return &st.Connections[i]
		}
	}
	return nil
}

// forDomain finds the enabled connection that owns an email domain.
func (st *ssoSettings) forDomain(domain string) *ssoConnection {
	for i := range st.Connections {
		c := &st.Connections[i]
		if c.Enabled && slices.Contains(c.Domains, domain) {
			return c
		}
	}
	return nil
}

func (st *ssoSettings) googleReady() bool {
	if st.GoogleClientID == "" || st.GoogleSecretEnc == "" {
		return false
	}
	return slices.ContainsFunc(st.Connections, func(c ssoConnection) bool { return c.Enabled && c.Type == "google" })
}

func (s *Server) loadSSO(ctx context.Context) *ssoSettings {
	var st ssoSettings
	_ = s.Meta.GetSetting(ctx, "sso", &st)
	return &st
}

func emailDomain(email string) string {
	if i := strings.LastIndexByte(email, '@'); i > 0 {
		return strings.ToLower(strings.TrimSpace(email[i+1:]))
	}
	return ""
}

func (s *Server) ssoRedirect() string {
	return strings.TrimRight(s.Cfg.PublicURL, "/") + "/auth/sso/callback"
}

func (s *Server) googleIssuer() string {
	return firstNonEmpty(s.GoogleIssuer, auth.GoogleIssuer)
}

// oidcFor returns the cached client for a connection (nil = the platform Google app).
func (s *Server) oidcFor(st *ssoSettings, c *ssoConnection) (*auth.OIDC, error) {
	issuer, clientID, secretEnc := s.googleIssuer(), st.GoogleClientID, st.GoogleSecretEnc
	var scopes []string
	if c != nil && c.Type != "google" {
		issuer, clientID, secretEnc = c.Issuer, c.ClientID, c.SecretEnc
		scopes = strings.Fields(firstNonEmpty(c.Scopes, "openid email profile"))
		if c.Type == "okta" && len(c.RoleMap) > 0 && !slices.Contains(scopes, "groups") {
			scopes = append(scopes, "groups") // Okta sends group names only when asked
		}
	}
	if clientID == "" || secretEnc == "" {
		return nil, errors.New("this sign-in option isn't fully set up")
	}
	key := strings.Join([]string{issuer, clientID, secretEnc, strings.Join(scopes, " ")}, "|")
	if v, ok := s.ssoClients.Load(key); ok {
		return v.(*auth.OIDC), nil
	}
	secret, err := s.Meta.Crypter().Decrypt(secretEnc)
	if err != nil {
		return nil, errors.New("this sign-in option's secret can't be read; save it again")
	}
	o := &auth.OIDC{Issuer: issuer, ClientID: clientID, ClientSecret: string(secret), RedirectURL: s.ssoRedirect(), Scopes: scopes}
	v, _ := s.ssoClients.LoadOrStore(key, o)
	return v.(*auth.OIDC), nil
}

// ---------------------------------------------------------------------------
// sign-in flow

// GET /auth/sso/login?conn=<id>|google&hint=<email>&return=<path>
func (s *Server) loginSSO(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	st := s.loadSSO(r.Context())
	connID, hint := q.Get("conn"), strings.TrimSpace(q.Get("hint"))
	var c *ssoConnection
	if connID != "google" {
		if c = st.conn(connID); c == nil || !c.Enabled {
			loginError(w, r, "This sign-in option isn't available. Ask your administrator.")
			return
		}
	} else if !st.googleReady() {
		loginError(w, r, "Google sign-in isn't set up.")
		return
	}
	o, err := s.oidcFor(st, c)
	if err != nil {
		loginError(w, r, err.Error())
		return
	}
	extra := url.Values{}
	if c == nil || c.Type == "google" {
		extra.Set("prompt", "select_account")
		// hd narrows Google's account picker to the Workspace domain
		if d := emailDomain(hint); d != "" {
			extra.Set("hd", d)
		} else if c != nil && len(c.Domains) == 1 {
			extra.Set("hd", c.Domains[0])
		}
	}
	f := auth.NewFlow(connID, q.Get("return"))
	u, err := o.AuthURL(r.Context(), f, hint, extra)
	if err != nil {
		slog.Warn("sso: authorize url", "conn", connID, "err", err)
		loginError(w, r, "The sign-in provider can't be reached right now. Try again shortly.")
		return
	}
	signed, err := s.Sessions.Sign(f)
	if err != nil {
		writeErr(w, 500, "internal error")
		return
	}
	http.SetCookie(w, &http.Cookie{Name: auth.FlowCookie, Value: signed, Path: "/auth/", MaxAge: 600, HttpOnly: true, Secure: s.Cfg.SecureCookies, SameSite: http.SameSiteLaxMode})
	http.Redirect(w, r, u, http.StatusFound)
}

// GET /auth/sso/callback?code=…&state=…
func (s *Server) callbackSSO(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	if e := q.Get("error"); e != "" {
		loginError(w, r, "Sign-in didn't finish: "+firstNonEmpty(q.Get("error_description"), e))
		return
	}
	ck, err := r.Cookie(auth.FlowCookie)
	if err != nil {
		loginError(w, r, "Sign-in session expired. Please try again.")
		return
	}
	http.SetCookie(w, &http.Cookie{Name: auth.FlowCookie, Value: "", Path: "/auth/", MaxAge: -1, HttpOnly: true, Secure: s.Cfg.SecureCookies})
	var f auth.Flow
	if err := s.Sessions.Unsign(ck.Value, &f); err != nil || f.State == "" || f.State != q.Get("state") || f.Conn == "" {
		loginError(w, r, "Invalid sign-in state. Please try again.")
		return
	}
	st := s.loadSSO(r.Context())
	var c *ssoConnection
	if f.Conn != "google" {
		if c = st.conn(f.Conn); c == nil || !c.Enabled {
			loginError(w, r, "This sign-in option was turned off.")
			return
		}
	}
	o, err := s.oidcFor(st, c)
	if err != nil {
		loginError(w, r, err.Error())
		return
	}
	id, err := o.Exchange(r.Context(), q.Get("code"), f)
	if err != nil {
		slog.Warn("sso: exchange failed", "conn", f.Conn, "err", err)
		loginError(w, r, "Your sign-in couldn't be verified. Please try again.")
		return
	}
	ip := clientIP(r, s.Cfg.TrustProxy)
	deny := func(msg string, detail string) {
		_ = s.Meta.Audit(r.Context(), meta.AuditEntry{Action: "login_denied", Resource: "session", UserEmail: id.Email,
			Detail: "sso " + f.Conn + ": " + detail, IP: ip})
		loginError(w, r, msg)
	}
	c, err = s.checkSSOIdentity(st, c, id)
	if err != nil {
		deny(err.Error(), err.Error())
		return
	}
	u, err := s.resolveSSOUser(r.Context(), c, id)
	if err != nil {
		deny(err.Error(), c.ID+": "+err.Error())
		return
	}
	if err := s.startSession(w, r, u, "sso:"+c.ID); err != nil {
		loginError(w, r, "Could not start session.")
		return
	}
	http.Redirect(w, r, f.Return, http.StatusFound)
}

// checkSSOIdentity enforces each connection's domains and, for the shared
// Google app, finds the connection from the Workspace domain.
func (s *Server) checkSSOIdentity(st *ssoSettings, c *ssoConnection, id *auth.OIDCIdentity) (*ssoConnection, error) {
	if id.Email == "" {
		return nil, errors.New("Your account didn't share an email address. Ask your administrator to allow the email scope.")
	}
	if id.EmailVerified != nil && !*id.EmailVerified {
		return nil, errors.New("Your email address isn't verified with your sign-in provider.")
	}
	domain := emailDomain(id.Email)
	if c == nil || c.Type == "google" {
		// Google: only Workspace accounts, and only domains a connection owns.
		if id.HostedDomain == "" || id.EmailVerified == nil {
			return nil, errors.New("Sign in with your organization's Google Workspace account, not a personal Google account.")
		}
		match := st.forDomain(id.HostedDomain)
		if match == nil || match.Type != "google" || (c != nil && match.ID != c.ID) {
			return nil, errors.New("Google sign-in isn't enabled for " + id.HostedDomain + ". Contact BlackHawk Data.")
		}
		c = match
	}
	if !slices.Contains(c.Domains, domain) {
		return nil, errors.New("Accounts at " + domain + " can't use this sign-in option.")
	}
	return c, nil
}

var roleRank = map[string]int{meta.RoleTenantViewer: 1, meta.RoleTenantAnalyst: 2, meta.RoleTenantAdmin: 3,
	meta.RoleMSSPViewer: 1, meta.RoleMSSPAnalyst: 2, meta.RoleMSSPAdmin: 3}

// roleFromGroups maps provider groups to the highest mapped Logged role.
func roleFromGroups(c *ssoConnection, groups []string) string {
	best := ""
	for _, g := range groups {
		for name, role := range c.RoleMap {
			if strings.EqualFold(name, g) && (best == "" || roleRank[role] > roleRank[best]) {
				best = role
			}
		}
	}
	return best
}

// resolveSSOUser links the identity to a Logged user, or creates one where allowed.
func (s *Server) resolveSSOUser(ctx context.Context, c *ssoConnection, id *auth.OIDCIdentity) (*meta.User, error) {
	if c.TenantID != "" {
		t, err := s.Meta.GetTenant(ctx, meta.AllScope, c.TenantID)
		if err != nil {
			return nil, errors.New("Your organization is not enabled for this portal. Contact BlackHawk Data.")
		}
		if t.Status == "suspended" {
			return nil, errors.New("Access for your organization is suspended.")
		}
	}
	key := c.ID + "|" + id.Subject
	mapped := roleFromGroups(c, id.Groups)
	u, err := s.Meta.UserByIdpKey(ctx, key)
	if errors.Is(err, meta.ErrNotFound) {
		u, err = s.Meta.UserByEmail(ctx, id.Email)
		if err == nil {
			// Link by email only within the connection's own organization, and
			// never take over an account already linked to another identity.
			if u.TenantID != c.TenantID {
				return nil, errors.New("This account belongs to a different organization.")
			}
			if u.IdpKey != "" && u.IdpKey != key {
				return nil, errors.New("This account is linked to a different sign-in.")
			}
		}
	}
	switch {
	case err == nil:
	case errors.Is(err, meta.ErrNotFound):
		role := mapped
		if role == "" && c.AllowJIT {
			role = c.DefaultRole
		}
		if role == "" {
			return nil, errors.New("Your account has not been invited. Ask your administrator for access.")
		}
		u = &meta.User{Email: id.Email, Name: id.Name, Role: role, TenantID: c.TenantID, Source: "jit"}
	default:
		return nil, errors.New("Sign-in failed.")
	}
	if u.Disabled {
		return nil, errors.New("Your account is disabled.")
	}
	u.IdpKey, u.SignIn = key, "sso:"+c.ID
	u.InviteHash, u.InviteExpires = "", time.Time{} // signing in accepts an invitation
	if u.Name == "" {
		u.Name = id.Name
	}
	if mapped != "" { // group mappings are authoritative when they match
		u.Role = mapped
	}
	if err := s.Meta.PutUser(ctx, u); err != nil {
		return nil, err
	}
	return u, nil
}

// POST /auth/discover {email, return} — which sign-in an address uses. It
// answers per domain, never per user, so it doesn't reveal who has an account.
func (s *Server) discoverSignIn(w http.ResponseWriter, r *http.Request) {
	if !s.discoverLimit.Allow(clientIP(r, s.Cfg.TrustProxy)) {
		writeErr(w, 429, "too many attempts, wait a minute")
		return
	}
	var b struct {
		Email  string `json:"email"`
		Return string `json:"return"`
	}
	if err := decode(r, &b); err != nil || !strings.Contains(b.Email, "@") {
		writeErr(w, 400, "enter your work email address")
		return
	}
	email := strings.ToLower(strings.TrimSpace(b.Email))
	domain := emailDomain(email)
	ret := auth.SafeReturn(b.Return)
	st := s.loadSSO(r.Context())
	if c := st.forDomain(domain); c != nil && c.Type == "ad" {
		writeJSON(w, 200, map[string]any{"method": "password", "name": c.Name, "type": "ad"})
		return
	}
	if c := st.forDomain(domain); c != nil && (c.Type != "google" || st.GoogleClientID != "") {
		writeJSON(w, 200, map[string]any{"method": "sso", "name": c.Name, "type": c.Type,
			"url": "/auth/sso/login?" + url.Values{"conn": {c.ID}, "hint": {email}, "return": {ret}}.Encode()})
		return
	}
	entra := s.entra(r.Context()) != nil
	entraURL := "/auth/login?" + url.Values{"hint": {email}, "return": {ret}}.Encode()
	if entra {
		if ts, err := s.Meta.ListTenants(r.Context(), meta.AllScope); err == nil {
			for _, t := range ts {
				if len(t.EntraTenantIDs) > 0 && domainAllowed(email, t.EmailDomains) {
					writeJSON(w, 200, map[string]any{"method": "entra", "url": entraURL})
					return
				}
			}
		}
	}
	switch {
	case s.Cfg.LocalLogin:
		writeJSON(w, 200, map[string]any{"method": "local"})
	case entra:
		writeJSON(w, 200, map[string]any{"method": "entra", "url": entraURL})
	default:
		writeJSON(w, 200, map[string]any{"method": "none"})
	}
}

// ---------------------------------------------------------------------------
// settings (BlackHawk admins)

func (c ssoConnection) public() map[string]any {
	return map[string]any{"id": c.ID, "type": c.Type, "name": c.Name, "tenant_id": c.TenantID, "domains": c.Domains, "issuer": c.Issuer,
		"client_id": c.ClientID, "secret_set": c.SecretEnc != "", "scopes": c.Scopes, "role_map": c.RoleMap, "allow_jit": c.AllowJIT,
		"default_role": c.DefaultRole, "enabled": c.Enabled, "created_at": c.CreatedAt,
		"ldap": c.LDAP, "collector_ids": c.CollectorIDs, "mfa_optional": c.MFAOptional,
		"sync_enabled": c.SyncEnabled, "sync_bind_dn": c.SyncBindDN, "sync_secret_set": c.SyncSecretEnc != "",
		"sync_at": c.SyncAt, "sync_count": c.SyncCount, "sync_error": c.SyncError}
}

// GET /settings/sso
func (s *Server) getSSOSettings(w http.ResponseWriter, r *http.Request, rc *reqCtx) error {
	st := s.loadSSO(r.Context())
	conns := []map[string]any{}
	for _, c := range st.Connections {
		conns = append(conns, c.public())
	}
	writeJSON(w, 200, map[string]any{"google_client_id": st.GoogleClientID, "google_secret_set": st.GoogleSecretEnc != "",
		"redirect_uri": s.ssoRedirect(), "connections": conns})
	return nil
}

func (s *Server) updateSSO(ctx context.Context, fn func(*ssoSettings) error) error {
	s.ssoMu.Lock()
	defer s.ssoMu.Unlock()
	st := s.loadSSO(ctx)
	if err := fn(st); err != nil {
		return err
	}
	return s.Meta.PutSetting(ctx, "sso", st)
}

// PUT /settings/sso/google {client_id, client_secret?}
func (s *Server) putGoogleApp(w http.ResponseWriter, r *http.Request, rc *reqCtx) error {
	var b struct {
		ClientID     string `json:"client_id"`
		ClientSecret string `json:"client_secret"`
	}
	if err := decode(r, &b); err != nil {
		return err
	}
	b.ClientID = strings.TrimSpace(b.ClientID)
	if b.ClientID != "" && !strings.HasSuffix(b.ClientID, ".apps.googleusercontent.com") {
		return errf(400, "a Google OAuth client ID ends in .apps.googleusercontent.com")
	}
	err := s.updateSSO(r.Context(), func(st *ssoSettings) error {
		st.GoogleClientID = b.ClientID
		if b.ClientID == "" {
			st.GoogleSecretEnc = ""
		} else if b.ClientSecret != "" {
			st.GoogleSecretEnc = s.Meta.Crypter().Encrypt([]byte(strings.TrimSpace(b.ClientSecret)))
		}
		if b.ClientID != "" && st.GoogleSecretEnc == "" {
			return errf(400, "the client secret is required")
		}
		return nil
	})
	if err != nil {
		return err
	}
	s.audit(r, rc, "", "update", "settings", "sso_google", b.ClientID)
	return s.getSSOSettings(w, r, rc)
}

type ssoBody struct {
	Type         string            `json:"type"`
	Name         string            `json:"name"`
	TenantID     string            `json:"tenant_id"`
	Domains      []string          `json:"domains"`
	Issuer       string            `json:"issuer"`
	ClientID     string            `json:"client_id"`
	ClientSecret string            `json:"client_secret"`
	Scopes       string            `json:"scopes"`
	RoleMap      map[string]string `json:"role_map"`
	AllowJIT     bool              `json:"allow_jit"`
	DefaultRole  string            `json:"default_role"`
	Enabled      *bool             `json:"enabled"`
	LDAP         *directory.Config `json:"ldap"`
	CollectorIDs []string          `json:"collector_ids"`
	MFAOptional  bool              `json:"mfa_optional"`
	SyncEnabled  bool              `json:"sync_enabled"`
	SyncBindDN   string            `json:"sync_bind_dn"`
	SyncPassword string            `json:"sync_password"`
}

// validIssuer: https, or http only on this machine (development and tests).
func validIssuer(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.RawQuery != "" || u.Fragment != "" {
		return errors.New("the issuer must be a URL such as https://acme.okta.com")
	}
	if u.Scheme == "https" {
		return nil
	}
	if ip := net.ParseIP(u.Hostname()); u.Scheme == "http" && (u.Hostname() == "localhost" || ip != nil && ip.IsLoopback()) {
		return nil
	}
	return errors.New("the issuer must use https")
}

func (s *Server) applySSOBody(ctx context.Context, st *ssoSettings, c *ssoConnection, b ssoBody) error {
	if b.Type != "google" && b.Type != "okta" && b.Type != "oidc" && b.Type != "ad" {
		return errf(400, "type must be google, okta, oidc or ad")
	}
	b.Name = strings.TrimSpace(b.Name)
	if b.Name == "" || len(b.Name) > 80 {
		return errf(400, "give the connection a name (up to 80 characters)")
	}
	if b.TenantID != "" {
		if _, err := s.Meta.GetTenant(ctx, meta.AllScope, b.TenantID); err != nil {
			return errf(400, "unknown client %q", b.TenantID)
		}
	}
	if len(b.Domains) == 0 || len(b.Domains) > 50 {
		return errf(400, "list the email domains that sign in with this connection")
	}
	var domains []string
	for _, d := range b.Domains {
		d = strings.ToLower(strings.TrimSpace(strings.TrimPrefix(d, "@")))
		if d == "" {
			continue
		}
		if !strings.Contains(d, ".") || strings.ContainsAny(d, " /@:") || len(d) > 253 {
			return errf(400, "%q isn't a domain", d)
		}
		for _, o := range st.Connections {
			if o.ID != c.ID && slices.Contains(o.Domains, d) {
				return errf(400, "%s already signs in with %s", d, o.Name)
			}
		}
		if !slices.Contains(domains, d) {
			domains = append(domains, d)
		}
	}
	if len(domains) == 0 {
		return errf(400, "list the email domains that sign in with this connection")
	}
	provider := b.TenantID == ""
	okRole := func(r string) bool { return meta.ValidRoles[r] && meta.IsMSSPRole(r) == provider }
	if len(b.RoleMap) > 100 {
		return errf(400, "up to 100 group mappings")
	}
	for g, r := range b.RoleMap {
		if strings.TrimSpace(g) == "" || !okRole(r) {
			return errf(400, "group %q maps to a role this organization can't have", g)
		}
	}
	if b.AllowJIT && !okRole(b.DefaultRole) {
		return errf(400, "choose the role new users get")
	}
	if !b.AllowJIT {
		b.DefaultRole = ""
	}
	c.Type, c.Name, c.TenantID, c.Domains, c.RoleMap, c.AllowJIT, c.DefaultRole = b.Type, b.Name, b.TenantID, domains, b.RoleMap, b.AllowJIT, b.DefaultRole
	if b.Enabled != nil {
		c.Enabled = *b.Enabled
	}
	if b.Type == "ad" {
		return s.applyADBody(ctx, c, b)
	}
	if b.Type == "google" {
		if st.GoogleClientID == "" {
			return errf(400, "set up BlackHawk's Google app first (Google app, above)")
		}
		c.Issuer, c.ClientID, c.SecretEnc, c.Scopes = "", "", "", ""
		return nil
	}
	b.Issuer = strings.TrimRight(strings.TrimSpace(b.Issuer), "/")
	if err := validIssuer(b.Issuer); err != nil {
		return errf(400, "%v", err)
	}
	if strings.TrimSpace(b.ClientID) == "" {
		return errf(400, "the client ID is required")
	}
	c.Issuer, c.ClientID, c.Scopes = b.Issuer, strings.TrimSpace(b.ClientID), strings.Join(strings.Fields(b.Scopes), " ")
	if b.ClientSecret != "" {
		c.SecretEnc = s.Meta.Crypter().Encrypt([]byte(strings.TrimSpace(b.ClientSecret)))
	}
	if c.SecretEnc == "" {
		return errf(400, "the client secret is required")
	}
	// check the issuer answers like an OpenID Connect provider
	dctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if _, err := (&auth.OIDC{Issuer: c.Issuer, ClientID: c.ClientID}).Discover(dctx); err != nil {
		return errf(400, "%v", err)
	}
	return nil
}

// POST /settings/sso/connections
func (s *Server) createSSOConnection(w http.ResponseWriter, r *http.Request, rc *reqCtx) error {
	var b ssoBody
	if err := decode(r, &b); err != nil {
		return err
	}
	raw := make([]byte, 4)
	_, _ = rand.Read(raw)
	c := ssoConnection{ID: b.Type + "-" + hex.EncodeToString(raw), Enabled: true, CreatedAt: time.Now().UTC()}
	err := s.updateSSO(r.Context(), func(st *ssoSettings) error {
		if len(st.Connections) >= 500 {
			return errf(400, "too many connections")
		}
		if err := s.applySSOBody(r.Context(), st, &c, b); err != nil {
			return err
		}
		st.Connections = append(st.Connections, c)
		return nil
	})
	if err != nil {
		return err
	}
	s.audit(r, rc, c.TenantID, "create", "sso_connection", c.ID, c.Name+" "+strings.Join(c.Domains, ","))
	writeJSON(w, 201, c.public())
	return nil
}

// PUT /settings/sso/connections/{id}
func (s *Server) updateSSOConnection(w http.ResponseWriter, r *http.Request, rc *reqCtx) error {
	var b ssoBody
	if err := decode(r, &b); err != nil {
		return err
	}
	var out ssoConnection
	err := s.updateSSO(r.Context(), func(st *ssoSettings) error {
		c := st.conn(r.PathValue("id"))
		if c == nil {
			return meta.ErrNotFound
		}
		cp := *c
		if err := s.applySSOBody(r.Context(), st, &cp, b); err != nil {
			return err
		}
		*c, out = cp, cp
		return nil
	})
	if err != nil {
		return err
	}
	s.audit(r, rc, out.TenantID, "update", "sso_connection", out.ID, fmt.Sprintf("%s enabled=%v", out.Name, out.Enabled))
	writeJSON(w, 200, out.public())
	return nil
}

// DELETE /settings/sso/connections/{id}. Linked users keep their accounts
// and can be invited again with another sign-in.
func (s *Server) deleteSSOConnection(w http.ResponseWriter, r *http.Request, rc *reqCtx) error {
	id := r.PathValue("id")
	err := s.updateSSO(r.Context(), func(st *ssoSettings) error {
		i := slices.IndexFunc(st.Connections, func(c ssoConnection) bool { return c.ID == id })
		if i < 0 {
			return meta.ErrNotFound
		}
		st.Connections = slices.Delete(st.Connections, i, i+1)
		return nil
	})
	if err != nil {
		return err
	}
	s.audit(r, rc, "", "delete", "sso_connection", id, "")
	writeJSON(w, 200, map[string]string{"status": "deleted"})
	return nil
}

// GET /sso/connections — what user admins can invite people to sign in with.
func (s *Server) listSSOConnections(w http.ResponseWriter, r *http.Request, rc *reqCtx) error {
	st := s.loadSSO(r.Context())
	out := []map[string]any{}
	for _, c := range st.Connections {
		if !c.Enabled || (c.Type == "google" && st.GoogleClientID == "") {
			continue
		}
		if !rc.P.IsProvider() && c.TenantID != rc.P.TenantID {
			continue
		}
		out = append(out, map[string]any{"id": c.ID, "type": c.Type, "name": c.Name, "tenant_id": c.TenantID, "domains": c.Domains})
	}
	writeJSON(w, 200, map[string]any{"connections": out})
	return nil
}

// ssoForUser picks the connection an invited user signs in with ("" = none).
func (s *Server) ssoForUser(ctx context.Context, u *meta.User, want string) (*ssoConnection, error) {
	st := s.loadSSO(ctx)
	domain := emailDomain(u.Email)
	if want == "" {
		c := st.forDomain(domain)
		if c != nil && c.TenantID == u.TenantID && (c.Type != "google" || st.GoogleClientID != "") {
			return c, nil
		}
		return nil, nil
	}
	c := st.conn(strings.TrimPrefix(want, "sso:"))
	switch {
	case c == nil || !c.Enabled:
		return nil, errf(400, "that sign-in option isn't available")
	case c.TenantID != u.TenantID:
		return nil, errf(400, "%s is for a different organization", c.Name)
	case !slices.Contains(c.Domains, domain):
		return nil, errf(400, "%s doesn't sign in %s addresses", c.Name, domain)
	}
	return c, nil
}

// applyADBody checks an Active Directory connection.
func (s *Server) applyADBody(ctx context.Context, c *ssoConnection, b ssoBody) error {
	if b.LDAP == nil {
		return errf(400, "enter the domain controllers")
	}
	cfg := *b.LDAP
	for i, u := range cfg.URLs {
		cfg.URLs[i] = strings.TrimSpace(u)
	}
	cfg.URLs = slices.DeleteFunc(cfg.URLs, func(u string) bool { return u == "" })
	if err := cfg.Validate(); err != nil {
		return errf(400, "%v", err)
	}
	if len(b.CollectorIDs) == 0 || len(b.CollectorIDs) > 20 {
		return errf(400, "choose the collectors that can reach the domain controllers")
	}
	for _, id := range b.CollectorIDs {
		col, err := s.Meta.GetCollector(ctx, meta.AllScope, id)
		if err != nil {
			return errf(400, "unknown collector %q", id)
		}
		if c.TenantID != "" && col.TenantID != c.TenantID {
			return errf(400, "collector %s belongs to a different client", col.Name)
		}
	}
	c.LDAP, c.CollectorIDs, c.MFAOptional = &cfg, b.CollectorIDs, b.MFAOptional
	c.Issuer, c.ClientID, c.SecretEnc, c.Scopes = "", "", "", ""
	// directory sync (needs a read-only service account)
	syncChanged := c.SyncEnabled != b.SyncEnabled || c.SyncBindDN != strings.TrimSpace(b.SyncBindDN) || b.SyncPassword != ""
	c.SyncEnabled, c.SyncBindDN = b.SyncEnabled, strings.TrimSpace(b.SyncBindDN)
	if b.SyncPassword != "" {
		c.SyncSecretEnc = s.Meta.Crypter().Encrypt([]byte(b.SyncPassword))
	}
	if c.SyncEnabled {
		if c.TenantID == "" {
			return errf(400, "directory sync is for client directories")
		}
		if c.SyncBindDN == "" || c.SyncSecretEnc == "" {
			return errf(400, "directory sync needs a read-only service account and its password")
		}
	}
	if syncChanged || c.SyncVersion == 0 {
		c.SyncVersion++ // collectors pick up the change at their next heartbeat
	}
	return nil
}
