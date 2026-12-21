package server

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"time"

	"github.com/bhd-cap/logged/internal/auth"
	"github.com/bhd-cap/logged/internal/directory"
	"github.com/bhd-cap/logged/internal/meta"
)

type loginBody struct {
	Email    string `json:"email"`
	Password string `json:"password"`
	Code     string `json:"code"`
}

// adFor finds the enabled Active Directory connection for an address.
func (s *Server) adFor(ctx context.Context, email string) *ssoConnection {
	d := emailDomain(email)
	if d == "" {
		return nil
	}
	st := s.loadSSO(ctx)
	if c := st.forDomain(d); c != nil && c.Type == "ad" && c.LDAP != nil {
		cp := *c
		return &cp
	}
	return nil
}

// adMessages are what a person sees for each refusal.
var adMessages = map[string]string{
	"locked":           "Your account is locked out. Wait, or ask your IT team to unlock it.",
	"disabled":         "Your account is disabled in your organization's directory.",
	"expired":          "Your account has expired in your organization's directory.",
	"password_expired": "Your password has expired. Change it on a work computer, then sign in.",
	"must_change":      "You must change your password before signing in. Change it on a work computer first.",
	"not_allowed":      "Your directory doesn't allow you to sign in right now.",
}

// loginAD checks the password through a collector, links the account, and
// asks for (or enrolls) an authenticator code.
func (s *Server) loginAD(w http.ResponseWriter, r *http.Request, c *ssoConnection, body loginBody, ip string) {
	fail := func(status int, msg, detail string, extra map[string]any) {
		_ = s.Meta.Audit(r.Context(), meta.AuditEntry{Action: "login_failed", Resource: "session", UserEmail: body.Email, Detail: "ad " + c.ID + ": " + detail, IP: ip})
		out := map[string]any{"error": msg}
		for k, v := range extra {
			out[k] = v
		}
		writeJSON(w, status, out)
	}
	if body.Password == "" {
		fail(401, "invalid email or password", "empty password", nil)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	raw, err := s.relay.dispatch(ctx, c.CollectorIDs, func(id string) map[string]any {
		return map[string]any{"request": directory.AuthRequest{ID: id, Config: *c.LDAP, Username: body.Email, Password: body.Password}}
	})
	var res directory.AuthResult
	if err == nil {
		err = json.Unmarshal(raw, &res)
	}
	if err != nil {
		fail(503, "Your organization's directory can't be reached right now. Try again in a minute, or contact BlackHawk Data.", err.Error(), nil)
		return
	}
	if !res.OK {
		switch res.Code {
		case "invalid":
			fail(401, "invalid email or password", "invalid credentials", nil)
		case "unavailable", "config":
			fail(503, "Your organization's directory can't check passwords right now. Contact BlackHawk Data.", res.Code+": "+res.Message, nil)
		default:
			fail(401, firstNonEmpty(adMessages[res.Code], "invalid email or password"), res.Code, nil)
		}
		return
	}
	du := res.User
	if du == nil {
		fail(503, "Your organization's directory gave an incomplete answer.", "no user in result", nil)
		return
	}
	verified := true
	id := &auth.OIDCIdentity{Subject: firstNonEmpty(du.GUID, strings.ToLower(du.DN)), Email: body.Email, EmailVerified: &verified,
		Name: du.DisplayName, Groups: du.Groups}
	u, err := s.resolveSSOUser(r.Context(), c, id)
	if err != nil {
		fail(403, err.Error(), err.Error(), nil)
		return
	}
	if !c.MFAOptional {
		ok, payload := s.adSecondFactor(r.Context(), u, body.Code)
		if !ok {
			msg, _ := payload["error"].(string)
			fail(401, msg, "authenticator", payload)
			return
		}
	}
	if err := s.startSession(w, r, u, "ad:"+c.ID); err != nil {
		writeErr(w, 500, "internal error")
		return
	}
	writeJSON(w, 200, map[string]any{"user": u.Public()})
}

// adSecondFactor checks the authenticator code, or enrolls an authenticator
// on the first sign-in (the directory password has just been verified).
func (s *Server) adSecondFactor(ctx context.Context, u *meta.User, code string) (bool, map[string]any) {
	code = strings.TrimSpace(code)
	if u.TOTPSecretEnc != "" {
		if code == "" {
			return false, map[string]any{"error": "enter the 6-digit code from your authenticator app", "mfa_required": true}
		}
		secret, err := s.Meta.Crypter().Decrypt(u.TOTPSecretEnc)
		ok, step := false, u.TOTPLastStep
		if err == nil {
			ok, step = auth.VerifyTOTP(string(secret), code, time.Now(), u.TOTPLastStep)
		}
		if !ok {
			return false, map[string]any{"error": "that code didn't match", "mfa_required": true}
		}
		u.TOTPLastStep = step
		_ = s.Meta.PutUser(ctx, u)
		return true, nil
	}
	// first sign-in: set up an authenticator app
	secret := ""
	if b, err := s.Meta.Crypter().Decrypt(u.TOTPPendingEnc); err == nil && len(b) > 0 {
		secret = string(b)
	} else {
		secret = auth.NewTOTPSecret()
		u.TOTPPendingEnc = s.Meta.Crypter().Encrypt([]byte(secret))
		_ = s.Meta.PutUser(ctx, u)
	}
	org := "BlackHawk Data"
	if u.TenantID != "" {
		if t, err := s.Meta.GetTenant(ctx, meta.AllScope, u.TenantID); err == nil {
			org = t.Name
		}
	}
	enroll := map[string]any{"mfa_enroll": true, "totp_secret": secret, "totp_uri": auth.TOTPURI(secret, u.Email, "Logged ("+org+")")}
	if code == "" {
		enroll["error"] = "Set up an authenticator app to finish signing in."
		return false, enroll
	}
	ok, step := auth.VerifyTOTP(secret, code, time.Now(), 0)
	if !ok {
		enroll["error"] = "that code didn't match; check the time on your phone and enter the current code"
		return false, enroll
	}
	u.TOTPSecretEnc, u.TOTPPendingEnc, u.TOTPLastStep = u.TOTPPendingEnc, "", step
	if err := s.Meta.PutUser(ctx, u); err != nil {
		return false, map[string]any{"error": "internal error"}
	}
	_ = s.Meta.Audit(ctx, meta.AuditEntry{TenantID: u.TenantID, UserID: u.ID, UserEmail: u.Email, Action: "mfa_enrolled", Resource: "user", ResourceID: u.ID})
	return true, nil
}
