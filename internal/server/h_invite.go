package server

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"html"
	"log/slog"
	"net/http"
	"net/mail"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/bhd-cap/logged/internal/auth"
	"github.com/bhd-cap/logged/internal/mailer"
	"github.com/bhd-cap/logged/internal/meta"
)

const inviteTTL = 7 * 24 * time.Hour

// ---------------------------------------------------------------------------
// email settings (Settings → Email); stored with secrets encrypted

type emailSetting struct {
	mailer.Config
	PasswordEnc     string `json:"password_enc,omitempty"`
	ClientSecretEnc string `json:"client_secret_enc,omitempty"`
}

// emailFromEnv supports headless deployments (LOGGED_SMTP_*).
func emailFromEnv() *mailer.Config {
	host := os.Getenv("LOGGED_SMTP_HOST")
	if host == "" {
		return nil
	}
	port, _ := strconv.Atoi(os.Getenv("LOGGED_SMTP_PORT"))
	if port == 0 {
		port = 587
	}
	return &mailer.Config{Provider: "smtp", Host: host, Port: port, Security: os.Getenv("LOGGED_SMTP_SECURITY"),
		Username: os.Getenv("LOGGED_SMTP_USERNAME"), Password: os.Getenv("LOGGED_SMTP_PASSWORD"),
		From: os.Getenv("LOGGED_SMTP_FROM"), FromName: os.Getenv("LOGGED_SMTP_FROM_NAME")}
}

// mailConfig returns the effective mail setup: Settings first, then env.
func (s *Server) mailConfig(ctx context.Context) (*mailer.Config, string) {
	var st emailSetting
	if err := s.Meta.GetSetting(ctx, "email", &st); err == nil && st.Provider != "" {
		c := st.Config
		if b, err := s.Meta.Crypter().Decrypt(st.PasswordEnc); err == nil {
			c.Password = string(b)
		}
		if b, err := s.Meta.Crypter().Decrypt(st.ClientSecretEnc); err == nil {
			c.ClientSecret = string(b)
		}
		return &c, "settings"
	}
	if c := emailFromEnv(); c != nil {
		return c, "environment"
	}
	return nil, ""
}

func (s *Server) sendMail(ctx context.Context, m mailer.Message) error {
	c, _ := s.mailConfig(ctx)
	if c == nil {
		return errMailNotConfigured
	}
	if s.MailHook != nil { // tests
		return s.MailHook(*c, m)
	}
	return mailer.Send(ctx, *c, m)
}

var errMailNotConfigured = fmt.Errorf("email is not set up")

// GET /settings/email
func (s *Server) getEmailSettings(w http.ResponseWriter, r *http.Request, rc *reqCtx) error {
	c, from := s.mailConfig(r.Context())
	out := map[string]any{"configured": c != nil, "source": from}
	if c != nil {
		out["config"] = c // Password/ClientSecret are json:"-"
		out["password_set"] = c.Password != ""
		out["client_secret_set"] = c.ClientSecret != ""
	}
	writeJSON(w, 200, out)
	return nil
}

// PUT /settings/email {provider, from, …, password?, client_secret?}; empty secrets keep the stored ones.
func (s *Server) putEmailSettings(w http.ResponseWriter, r *http.Request, rc *reqCtx) error {
	var b struct {
		mailer.Config
		Password     *string `json:"password"`
		ClientSecret *string `json:"client_secret"`
		Clear        bool    `json:"clear"`
	}
	if err := decode(r, &b); err != nil {
		return err
	}
	if b.Clear {
		if err := s.Meta.PutSetting(r.Context(), "email", emailSetting{}); err != nil {
			return err
		}
		s.audit(r, rc, "", "update", "settings", "email", "cleared")
		writeJSON(w, 200, map[string]any{"configured": false})
		return nil
	}
	var cur emailSetting
	_ = s.Meta.GetSetting(r.Context(), "email", &cur)
	st := emailSetting{Config: b.Config, PasswordEnc: cur.PasswordEnc, ClientSecretEnc: cur.ClientSecretEnc}
	if b.Password != nil && *b.Password != "" {
		st.PasswordEnc = s.Meta.Crypter().Encrypt([]byte(*b.Password))
	}
	if b.ClientSecret != nil && *b.ClientSecret != "" {
		st.ClientSecretEnc = s.Meta.Crypter().Encrypt([]byte(*b.ClientSecret))
	}
	if st.Provider == "smtp" && st.Security == "" {
		st.Security = "starttls"
	}
	if err := st.Config.Validate(); err != nil {
		return errf(400, "%v", err)
	}
	if st.Provider == "graph" && st.ClientSecretEnc == "" {
		return errf(400, "client secret is required")
	}
	if err := s.Meta.PutSetting(r.Context(), "email", st); err != nil {
		return err
	}
	s.audit(r, rc, "", "update", "settings", "email", st.Provider+" "+st.From)
	return s.getEmailSettings(w, r, rc)
}

// POST /settings/email/test {to}
func (s *Server) testEmail(w http.ResponseWriter, r *http.Request, rc *reqCtx) error {
	var b struct {
		To string `json:"to"`
	}
	if err := decode(r, &b); err != nil {
		return err
	}
	if b.To == "" {
		b.To = rc.P.Email
	}
	err := s.sendMail(r.Context(), mailer.Message{To: []string{b.To}, Subject: "Logged test email",
		Text: "This is a test message from Logged. Email delivery for invitations is working.",
		HTML: emailHTML("Email is working", "<p>This is a test message from Logged. Email delivery for invitations is working.</p>")})
	if err != nil {
		writeJSON(w, 200, map[string]any{"ok": false, "error": err.Error()})
		return nil
	}
	writeJSON(w, 200, map[string]any{"ok": true, "to": b.To})
	return nil
}

// ---------------------------------------------------------------------------
// invitations

func newInviteToken() (token, hash string) {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	token = base64.RawURLEncoding.EncodeToString(b)
	return token, hashInvite(token)
}

func hashInvite(token string) string {
	h := sha256.Sum256([]byte("logged-invite:" + token))
	return hex.EncodeToString(h[:])
}

// entraFor reports whether this user can sign in with Microsoft.
func (s *Server) entraFor(ctx context.Context, u *meta.User) bool {
	if s.entra(ctx) == nil {
		return false
	}
	if u.TenantID == "" {
		return true // BlackHawk staff, provider directory
	}
	t, err := s.Meta.GetTenant(ctx, meta.AllScope, u.TenantID)
	return err == nil && len(t.EntraTenantIDs) > 0
}

type inviteResult struct {
	Sent    bool      `json:"sent"`
	Link    string    `json:"link,omitempty"` // shown to the admin only when the email was not sent
	SignIn  string    `json:"sign_in"`
	Expires time.Time `json:"expires"`
	Error   string    `json:"error,omitempty"`
}

// issueInvite gives the user a fresh invitation and emails it. The previous
// link stops working. A local account's password and MFA are replaced when
// the new invitation is accepted.
func (s *Server) issueInvite(ctx context.Context, rc *reqCtx, u *meta.User, signIn string) (*inviteResult, error) {
	var sso *ssoConnection
	switch {
	case signIn == "":
		signIn = "local"
		if c, _ := s.ssoForUser(ctx, u, ""); c != nil { // the domain's own identity provider first
			sso, signIn = c, "sso:"+c.ID
		} else if s.entraFor(ctx, u) {
			signIn = "entra"
		}
	case strings.HasPrefix(signIn, "sso:"):
		c, err := s.ssoForUser(ctx, u, signIn)
		if err != nil {
			return nil, err
		}
		sso = c
	case signIn == "entra":
		if !s.entraFor(ctx, u) {
			return nil, errf(400, "Microsoft sign-in isn't available for this user: set up Entra ID, and for client users add the client's directory id")
		}
	case signIn == "local":
	default:
		return nil, errf(400, "sign_in must be entra, local or sso:<connection>")
	}
	if signIn == "local" && !s.Cfg.LocalLogin {
		return nil, errf(400, "local sign-in is turned off (LOGGED_LOCAL_LOGIN); invite with Microsoft sign-in instead")
	}
	if sso != nil && sso.Type == "ad" {
		u.TOTPSecretEnc, u.TOTPLastStep = "", 0 // they set up a new authenticator at their next sign-in
	}
	token, hash := newInviteToken()
	u.InviteHash, u.InviteExpires, u.SignIn = hash, time.Now().UTC().Add(inviteTTL), signIn
	u.InvitedBy = firstNonEmpty(rc.P.Name, rc.P.Email)
	u.TOTPPendingEnc = ""
	if err := s.Meta.PutUser(ctx, u); err != nil {
		return nil, err
	}
	link := strings.TrimRight(s.Cfg.PublicURL, "/") + "/invite#" + token
	res := &inviteResult{SignIn: signIn, Expires: u.InviteExpires}
	org := "BlackHawk Data"
	if u.TenantID != "" {
		if t, err := s.Meta.GetTenant(ctx, meta.AllScope, u.TenantID); err == nil {
			org = t.Name
		}
	}
	ssoName := ""
	if sso != nil {
		ssoName = ssoLabel(sso)
	}
	err := s.sendMail(ctx, inviteMessage(u, org, link, ssoName))
	switch {
	case err == nil:
		res.Sent = true
	default:
		res.Link = link
		if err != errMailNotConfigured {
			res.Error = "the invitation email could not be sent: " + err.Error()
			slog.Warn("invitation email failed", "user", u.Email, "err", err)
		}
	}
	return res, nil
}

// ssoLabel is how people know the provider: "Google", "Okta", or the connection's name.
func ssoLabel(c *ssoConnection) string {
	switch c.Type {
	case "google":
		return "Google"
	case "okta":
		return "Okta"
	}
	return c.Name // Active Directory and other providers go by their connection name
}

func inviteMessage(u *meta.User, org, link, ssoName string) mailer.Message {
	how := "You'll choose a password and set up an authenticator app (Microsoft Authenticator, Google Authenticator, 1Password or similar)."
	switch {
	case u.SignIn == "entra":
		how = "You'll sign in with your Microsoft work account, " + u.Email + "."
	case ssoName != "":
		how = "You'll sign in with your " + ssoName + " account, " + u.Email + "."
	}
	who := firstNonEmpty(u.InvitedBy, "BlackHawk Data")
	exp := u.InviteExpires.Format("January 2, 2006")
	text := fmt.Sprintf("%s invited you to Logged, BlackHawk Data's security operations portal, for %s.\n\nAccept the invitation:\n%s\n\n%s\n\nThe link works once and expires on %s. If you weren't expecting this, you can ignore this email.\n",
		who, org, link, how, exp)
	body := fmt.Sprintf(`<p>%s invited you to <strong>Logged</strong>, BlackHawk Data's security operations portal, for %s.</p>
<p style="margin:24px 0"><a href="%s" style="background:#3ab4f2;color:#0b1019;padding:10px 18px;border-radius:6px;text-decoration:none;font-weight:600">Accept invitation</a></p>
<p>%s</p>
<p style="color:#66738a;font-size:13px">The link works once and expires on %s. If you weren't expecting this, you can ignore this email.</p>`,
		html.EscapeString(who), html.EscapeString(org), html.EscapeString(link), html.EscapeString(how), exp)
	return mailer.Message{To: []string{u.Email}, Subject: "You're invited to Logged (" + org + ")", Text: text, HTML: emailHTML("You're invited to Logged", body)}
}

func emailHTML(title, body string) string {
	return `<!doctype html><html><body style="margin:0;background:#f4f6f9;font-family:Segoe UI,Arial,sans-serif;color:#1b2433">
<table width="100%" cellpadding="0" cellspacing="0"><tr><td align="center" style="padding:32px 12px">
<table width="560" cellpadding="0" cellspacing="0" style="background:#ffffff;border-radius:8px;padding:28px 32px;text-align:left">
<tr><td style="font-size:20px;font-weight:600;padding-bottom:12px">` + html.EscapeString(title) + `</td></tr>
<tr><td style="font-size:15px;line-height:1.55">` + body + `</td></tr></table>
<p style="color:#8a94a6;font-size:12px">Logged by BlackHawk Data</p></td></tr></table></body></html>`
}

// POST /users/{id}/invite {sign_in?} — send (or resend) an invitation / sign-in reset link.
func (s *Server) resendInvite(w http.ResponseWriter, r *http.Request, rc *reqCtx) error {
	u, err := s.Meta.GetUser(r.Context(), rc.MS, r.PathValue("id"))
	if err != nil {
		return err
	}
	if !canManageRole(rc.P, u.Role, u.TenantID) {
		return errForbidden
	}
	if u.Disabled {
		return errf(400, "the user is disabled")
	}
	var b struct {
		SignIn string `json:"sign_in"`
	}
	_ = decode(r, &b)
	res, err := s.issueInvite(r.Context(), rc, u, firstNonEmpty(b.SignIn, u.SignIn))
	if err != nil {
		return err
	}
	s.audit(r, rc, u.TenantID, "invite", "user", u.ID, u.Email)
	writeJSON(w, 200, map[string]any{"user": u.View(), "invite": res})
	return nil
}

// ---------------------------------------------------------------------------
// accepting (public, rate-limited; the token travels in the body, never the URL)

func (s *Server) inviteUser(r *http.Request, token string) (*meta.User, error) {
	if len(token) < 20 || len(token) > 100 {
		return nil, meta.ErrNotFound
	}
	u, err := s.Meta.UserByInviteHash(r.Context(), hashInvite(token))
	if err != nil || u.Disabled || time.Now().After(u.InviteExpires) {
		return nil, meta.ErrNotFound
	}
	return u, nil
}

// POST /api/v1/invites/lookup {token}
func (s *Server) lookupInvite(w http.ResponseWriter, r *http.Request) {
	if !s.loginLimit.Allow(clientIP(r, s.Cfg.TrustProxy)) {
		writeErr(w, 429, "too many attempts, wait a minute")
		return
	}
	var b struct {
		Token string `json:"token"`
	}
	if err := decode(r, &b); err != nil {
		writeErr(w, 400, "invalid request")
		return
	}
	u, err := s.inviteUser(r, b.Token)
	if err != nil {
		writeErr(w, 404, "This invitation link is invalid or has expired. Ask your administrator for a new one.")
		return
	}
	org := "BlackHawk Data"
	if u.TenantID != "" {
		if t, err := s.Meta.GetTenant(r.Context(), meta.AllScope, u.TenantID); err == nil {
			org = t.Name
		}
	}
	out := map[string]any{"email": u.Email, "name": u.Name, "organization": org, "sign_in": u.SignIn, "expires": u.InviteExpires, "invited_by": u.InvitedBy}
	if strings.HasPrefix(u.SignIn, "sso:") {
		if c, err := s.ssoForUser(r.Context(), u, u.SignIn); err == nil {
			out["sso_name"] = ssoLabel(c)
			out["sso_url"] = "/auth/sso/login?" + url.Values{"conn": {c.ID}, "hint": {u.Email}, "return": {"/"}}.Encode()
			if c.Type == "ad" { // the network password, typed on Logged's sign-in page
				out["sso_url"] = "/login?" + url.Values{"email": {u.Email}}.Encode()
			}
		} else {
			writeErr(w, 404, "This invitation's sign-in option was turned off. Ask your administrator for a new invitation.")
			return
		}
	}
	if u.SignIn == "local" {
		// one enrollment secret per invitation; reloading the page keeps it
		secret := ""
		if b, err := s.Meta.Crypter().Decrypt(u.TOTPPendingEnc); err == nil && len(b) > 0 {
			secret = string(b)
		} else {
			secret = auth.NewTOTPSecret()
			u.TOTPPendingEnc = s.Meta.Crypter().Encrypt([]byte(secret))
			if err := s.Meta.PutUser(r.Context(), u); err != nil {
				writeErr(w, 500, "internal error")
				return
			}
		}
		out["totp_secret"] = secret
		out["totp_uri"] = auth.TOTPURI(secret, u.Email, "Logged ("+org+")")
	}
	writeJSON(w, 200, out)
}

// POST /api/v1/invites/accept {token, password, code}
func (s *Server) acceptInvite(w http.ResponseWriter, r *http.Request) {
	ip := clientIP(r, s.Cfg.TrustProxy)
	if !s.loginLimit.Allow(ip) {
		writeErr(w, 429, "too many attempts, wait a minute")
		return
	}
	var b struct {
		Token    string `json:"token"`
		Password string `json:"password"`
		Code     string `json:"code"`
	}
	if err := decode(r, &b); err != nil {
		writeErr(w, 400, "invalid request")
		return
	}
	u, err := s.inviteUser(r, b.Token)
	if err != nil {
		writeErr(w, 404, "This invitation link is invalid or has expired. Ask your administrator for a new one.")
		return
	}
	if u.SignIn != "local" {
		writeErr(w, 400, "this invitation is for single sign-on; use the sign-in button instead")
		return
	}
	if !s.Cfg.LocalLogin {
		writeErr(w, 400, "local sign-in is turned off")
		return
	}
	if msg := passwordProblem(b.Password, u.Email); msg != "" {
		writeErr(w, 400, msg)
		return
	}
	secret, err := s.Meta.Crypter().Decrypt(u.TOTPPendingEnc)
	if err != nil || len(secret) == 0 {
		writeErr(w, 400, "reload the invitation page to set up your authenticator app")
		return
	}
	ok, step := auth.VerifyTOTP(string(secret), b.Code, time.Now(), 0)
	if !ok {
		writeErr(w, 400, "that code didn't match; check the time on your phone and enter the current 6-digit code")
		return
	}
	hash, err := HashPassword(b.Password)
	if err != nil {
		writeErr(w, 500, "internal error")
		return
	}
	u.PasswordHash, u.TOTPSecretEnc, u.TOTPPendingEnc, u.TOTPLastStep = hash, u.TOTPPendingEnc, "", step
	u.InviteHash, u.InviteExpires, u.Source = "", time.Time{}, "local"
	u.TokenVersion++ // sign out anything signed in with an older password
	if err := s.Meta.PutUser(r.Context(), u); err != nil {
		writeErr(w, 500, "internal error")
		return
	}
	_ = s.Meta.Audit(r.Context(), meta.AuditEntry{TenantID: u.TenantID, UserID: u.ID, UserEmail: u.Email, Action: "invite_accepted", Resource: "user", ResourceID: u.ID, IP: ip})
	if err := s.startSession(w, r, u, "local"); err != nil {
		writeErr(w, 500, "internal error")
		return
	}
	writeJSON(w, 200, map[string]any{"user": u.Public()})
}

// passwordProblem: long enough to resist guessing, not the email address.
func passwordProblem(pw, email string) string {
	n := utf8.RuneCountInString(pw)
	switch {
	case n < 12:
		return "use at least 12 characters"
	case n > 200:
		return "use at most 200 characters"
	case strings.EqualFold(pw, email) || strings.Contains(strings.ToLower(pw), strings.ToLower(strings.Split(email, "@")[0])) && len(strings.Split(email, "@")[0]) >= 4:
		return "don't include your email name in the password"
	}
	return ""
}

func validEmail(e string) bool {
	a, err := mail.ParseAddress(e)
	return err == nil && a.Address == e && !strings.ContainsAny(e, "\r\n")
}
