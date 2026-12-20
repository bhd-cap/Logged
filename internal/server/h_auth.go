package server

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"golang.org/x/crypto/bcrypt"

	"github.com/bhd-cap/logged/internal/auth"
	"github.com/bhd-cap/logged/internal/meta"
)

func (s *Server) authConfig(w http.ResponseWriter, r *http.Request) {
	st := s.loadSSO(r.Context())
	writeJSON(w, 200, map[string]any{
		"entra":   s.entra(r.Context()) != nil,
		"google":  st.googleReady(),
		"sso":     slices.ContainsFunc(st.Connections, func(c ssoConnection) bool { return c.Enabled }),
		"local":   s.Cfg.LocalLogin,
		"demo":    s.Cfg.Demo,
		"version": s.Version,
	})
}

func (s *Server) startSession(w http.ResponseWriter, r *http.Request, u *meta.User, method string) error {
	tok, exp, err := s.Sessions.Issue(u.ID, u.TokenVersion)
	if err != nil {
		return err
	}
	s.Sessions.SetCookie(w, tok, exp)
	u.LastLogin = time.Now().UTC()
	_ = s.Meta.PutUser(r.Context(), u)
	s.forgetUser(u.ID)
	_ = s.Meta.Audit(r.Context(), meta.AuditEntry{TenantID: u.TenantID, UserID: u.ID, UserEmail: u.Email, Action: "login", Resource: "session",
		Detail: method, IP: clientIP(r, s.Cfg.TrustProxy)})
	return nil
}

// GET /auth/login?return=/t/acme&hint=jane@client.com
func (s *Server) loginEntra(w http.ResponseWriter, r *http.Request) {
	ent := s.entra(r.Context())
	if ent == nil {
		writeErr(w, 404, "Microsoft sign-in is not configured")
		return
	}
	hint := r.URL.Query().Get("hint")
	domain := ""
	if i := strings.LastIndexByte(hint, '@'); i > 0 {
		domain = hint[i+1:]
	}
	u, flow := ent.AuthURL(r.URL.Query().Get("return"), hint, domain)
	signed, err := s.Sessions.Sign(flow)
	if err != nil {
		writeErr(w, 500, "internal error")
		return
	}
	http.SetCookie(w, &http.Cookie{Name: auth.FlowCookie, Value: signed, Path: "/auth/", MaxAge: 600, HttpOnly: true, Secure: s.Cfg.SecureCookies, SameSite: http.SameSiteLaxMode})
	http.Redirect(w, r, u, http.StatusFound)
}

func loginError(w http.ResponseWriter, r *http.Request, msg string) {
	http.Redirect(w, r, "/login?error="+url.QueryEscape(msg), http.StatusFound)
}

// GET /auth/callback?code=…&state=…
func (s *Server) callbackEntra(w http.ResponseWriter, r *http.Request) {
	ent := s.entra(r.Context())
	if ent == nil {
		writeErr(w, 404, "not configured")
		return
	}
	if e := r.URL.Query().Get("error"); e != "" {
		loginError(w, r, "Microsoft sign-in failed: "+r.URL.Query().Get("error_description"))
		return
	}
	c, err := r.Cookie(auth.FlowCookie)
	if err != nil {
		loginError(w, r, "Sign-in session expired. Please try again.")
		return
	}
	http.SetCookie(w, &http.Cookie{Name: auth.FlowCookie, Value: "", Path: "/auth/", MaxAge: -1, HttpOnly: true, Secure: s.Cfg.SecureCookies})
	var flow auth.Flow
	if err := s.Sessions.Unsign(c.Value, &flow); err != nil || flow.State == "" || flow.State != r.URL.Query().Get("state") {
		loginError(w, r, "Invalid sign-in state. Please try again.")
		return
	}
	id, err := ent.Exchange(r.Context(), r.URL.Query().Get("code"), flow)
	if err != nil {
		slog.Warn("entra exchange failed", "err", err)
		loginError(w, r, "Microsoft sign-in could not be verified.")
		return
	}
	u, err := s.resolveEntraUser(r.Context(), id)
	if err != nil {
		_ = s.Meta.Audit(r.Context(), meta.AuditEntry{Action: "login_denied", Resource: "session", UserEmail: id.Email,
			Detail: "entra tid=" + id.TID + ": " + err.Error(), IP: clientIP(r, s.Cfg.TrustProxy)})
		loginError(w, r, err.Error())
		return
	}
	if err := s.startSession(w, r, u, "entra"); err != nil {
		loginError(w, r, "Could not start session.")
		return
	}
	http.Redirect(w, r, flow.Return, http.StatusFound)
}

// resolveEntraUser maps a verified identity to a Logged user (JIT where allowed).
func (s *Server) resolveEntraUser(ctx context.Context, id *auth.Identity) (*meta.User, error) {
	var tenant *meta.Tenant
	if !id.Provider {
		t, err := s.Meta.TenantByEntraTID(ctx, id.TID)
		if err != nil {
			return nil, errors.New("Your organization is not enabled for this portal. Contact BlackHawk Data.")
		}
		if t.Status == "suspended" {
			return nil, errors.New("Access for your organization is suspended.")
		}
		if len(t.EmailDomains) > 0 && !domainAllowed(id.Email, t.EmailDomains) {
			return nil, errors.New("Your account's domain is not allowed for this organization.")
		}
		tenant = t
	}
	tokenRole := auth.RoleFromAppRoles(id.Roles, id.Provider)
	u, err := s.Meta.UserByEntraOID(ctx, id.OID)
	if errors.Is(err, meta.ErrNotFound) {
		u, err = s.Meta.UserByEmail(ctx, id.Email)
		// First link by email only inside the same organization: an existing
		// user may never be claimed by an identity from a different directory.
		if err == nil && u.EntraTID != "" && !strings.EqualFold(u.EntraTID, id.TID) {
			return nil, errors.New("This account is linked to a different directory.")
		}
		if err == nil {
			if id.Provider && u.TenantID != "" || !id.Provider && (tenant == nil || u.TenantID != tenant.ID) {
				return nil, errors.New("This account belongs to a different organization.")
			}
		}
	}
	switch {
	case err == nil:
	case errors.Is(err, meta.ErrNotFound):
		// JIT provisioning
		role := tokenRole
		if id.Provider {
			if role == "" {
				return nil, errors.New("No Logged role is assigned to you in Entra ID (app roles Logged.MSSP.*).")
			}
			u = &meta.User{Email: id.Email, Name: id.Name, Role: role, Source: "jit"}
		} else {
			if !tenant.AllowJIT && role == "" {
				return nil, errors.New("Your account has not been invited. Ask your administrator for access.")
			}
			if role == "" {
				role = tenant.DefaultRole
			}
			u = &meta.User{Email: id.Email, Name: id.Name, Role: role, TenantID: tenant.ID, Source: "jit"}
		}
	default:
		return nil, errors.New("Sign-in failed.")
	}
	if u.Disabled {
		return nil, errors.New("Your account is disabled.")
	}
	u.EntraOID, u.EntraTID = id.OID, id.TID
	u.InviteHash, u.InviteExpires = "", time.Time{} // an invitation is accepted by signing in
	if u.Name == "" {
		u.Name = id.Name
	}
	if tokenRole != "" && tokenRole != u.Role { // Entra app roles are authoritative when present
		u.Role = tokenRole
	}
	if err := s.Meta.PutUser(ctx, u); err != nil {
		return nil, err
	}
	return u, nil
}

func domainAllowed(email string, domains []string) bool {
	i := strings.LastIndexByte(email, '@')
	if i < 0 {
		return false
	}
	d := strings.ToLower(email[i+1:])
	for _, x := range domains {
		if strings.EqualFold(strings.TrimSpace(x), d) {
			return true
		}
	}
	return false
}

// POST /auth/local {email, password} — break-glass accounts.
func (s *Server) loginLocal(w http.ResponseWriter, r *http.Request) {
	ip := clientIP(r, s.Cfg.TrustProxy)
	if !s.loginLimit.Allow(ip) {
		writeErr(w, 429, "too many attempts, wait a minute")
		return
	}
	var body loginBody
	if err := decode(r, &body); err != nil {
		writeErr(w, 400, "invalid request")
		return
	}
	body.Email = strings.ToLower(strings.TrimSpace(body.Email))
	// Active Directory domains: the client's directory checks the password.
	// A Logged password on the same address (a break-glass account) wins.
	if c := s.adFor(r.Context(), body.Email); c != nil {
		if u, err := s.Meta.UserByEmail(r.Context(), body.Email); err != nil || u.PasswordHash == "" {
			s.loginAD(w, r, c, body, ip)
			return
		}
	}
	if !s.Cfg.LocalLogin {
		writeErr(w, 404, "local sign-in disabled")
		return
	}
	u, err := s.Meta.UserByEmail(r.Context(), body.Email)
	if err != nil || u.PasswordHash == "" || u.Disabled || bcrypt.CompareHashAndPassword([]byte(u.PasswordHash), []byte(body.Password)) != nil {
		_ = s.Meta.Audit(r.Context(), meta.AuditEntry{Action: "login_failed", Resource: "session", UserEmail: body.Email, Detail: "local", IP: ip})
		writeErr(w, 401, "invalid email or password")
		return
	}
	if u.TOTPSecretEnc != "" { // second factor for accounts that enrolled an authenticator app
		if strings.TrimSpace(body.Code) == "" {
			writeJSON(w, 401, map[string]any{"error": "enter the 6-digit code from your authenticator app", "mfa_required": true})
			return
		}
		secret, err := s.Meta.Crypter().Decrypt(u.TOTPSecretEnc)
		ok, step := false, u.TOTPLastStep
		if err == nil {
			ok, step = auth.VerifyTOTP(string(secret), body.Code, time.Now(), u.TOTPLastStep)
		}
		if !ok {
			_ = s.Meta.Audit(r.Context(), meta.AuditEntry{Action: "login_failed", Resource: "session", UserEmail: body.Email, Detail: "local mfa", IP: ip})
			writeJSON(w, 401, map[string]any{"error": "that code didn't match", "mfa_required": true})
			return
		}
		u.TOTPLastStep = step
	}
	if err := s.startSession(w, r, u, "local"); err != nil {
		writeErr(w, 500, "internal error")
		return
	}
	writeJSON(w, 200, map[string]any{"user": u.Public()})
}

// POST /auth/demo {email} — demo mode only.
func (s *Server) loginDemo(w http.ResponseWriter, r *http.Request) {
	if !s.Cfg.Demo {
		writeErr(w, 404, "demo mode disabled")
		return
	}
	var body struct {
		Email string `json:"email"`
	}
	if err := decode(r, &body); err != nil {
		writeErr(w, 400, "invalid request")
		return
	}
	u, err := s.Meta.UserByEmail(r.Context(), body.Email)
	if err != nil || u.Source != "demo" {
		writeErr(w, 404, "unknown demo user")
		return
	}
	if err := s.startSession(w, r, u, "demo"); err != nil {
		writeErr(w, 500, "internal error")
		return
	}
	writeJSON(w, 200, map[string]any{"user": u.Public()})
}

// POST /auth/logout
func (s *Server) logout(w http.ResponseWriter, r *http.Request) {
	s.Sessions.ClearCookie(w)
	writeJSON(w, 200, map[string]string{"status": "signed out"})
}

// GET /api/v1/me
func (s *Server) me(w http.ResponseWriter, r *http.Request, rc *reqCtx) error {
	resp := map[string]any{"principal": rc.P, "permissions": rc.P.Perms()}
	var tenants []meta.Tenant
	if rc.P.IsProvider() {
		ts, err := s.Meta.ListTenants(r.Context(), rc.MS)
		if err != nil {
			return err
		}
		tenants = ts
	} else if t, err := s.Meta.GetTenant(r.Context(), meta.AllScope, rc.P.TenantID); err == nil {
		tenants = []meta.Tenant{*t}
	}
	type lite struct {
		ID, Name, Status, Tier string
	}
	var out []lite
	for _, t := range tenants {
		out = append(out, lite{t.ID, t.Name, t.Status, t.Tier})
	}
	resp["tenants"] = out
	writeJSON(w, 200, resp)
	return nil
}

// HashPassword is used by bootstrap and the users API.
func HashPassword(pw string) (string, error) {
	if len(pw) < 12 {
		return "", errf(400, "password must be at least 12 characters")
	}
	b, err := bcrypt.GenerateFromPassword([]byte(pw), 12)
	return string(b), err
}
