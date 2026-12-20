package connectors

import (
	"context"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/bhd-cap/logged/internal/schema"
)

func init() {
	Register(Spec{
		Type: "google_workspace", Name: "Google Workspace", Vendor: "Google", Category: "identity",
		Description: "Sign-ins (failures, suspicious logins, 2-Step Verification changes), admin console changes, SAML app sign-ins and OAuth token grants from the Admin SDK Reports API, using a service account with domain-wide delegation.",
		Fields: []Field{
			{Key: "service_account", Label: "Service account key (JSON)", Secret: true, Required: true, Help: "The key file of a service account with domain-wide delegation"},
			{Key: "admin_email", Label: "Admin to act as", Required: true, Help: "A Workspace admin (or a custom role with Reports access)"},
			{Key: "applications", Label: "Collect", Default: "login,admin,saml,token", Help: "Comma list of Reports applications: login, admin, saml, token, drive, user_accounts"},
			{Key: "api_url", Label: "API URL", Default: "https://admin.googleapis.com"},
		},
		Permissions: []string{"Domain-wide delegation scope https://www.googleapis.com/auth/admin.reports.audit.readonly"}, DefaultSec: 600,
		New: func() Puller { return &googleWS{} },
	})
}

type googleWS struct {
	token string
	exp   time.Time
}

// Reports data can arrive hours late, so each run looks back this far and
// skips activities it has already seen.
const googleOverlap = 3 * time.Hour

type googleCheckpoint struct {
	Since map[string]time.Time `json:"since"` // application -> newest activity time
	Seen  map[string]time.Time `json:"seen"`  // recent activity ids -> time
}

func (g *googleWS) auth(ctx context.Context, rc *Run) error {
	if g.token != "" && time.Now().Before(g.exp) {
		return nil
	}
	var sa struct {
		ClientEmail string `json:"client_email"`
		PrivateKey  string `json:"private_key"`
		TokenURI    string `json:"token_uri"`
	}
	if err := json.Unmarshal([]byte(rc.Secret("service_account")), &sa); err != nil || sa.ClientEmail == "" || sa.PrivateKey == "" {
		return fmt.Errorf("the service account key isn't a Google JSON key file")
	}
	key, err := parseRSAKey(sa.PrivateKey)
	if err != nil {
		return err
	}
	aud := firstNonEmpty(sa.TokenURI, "https://oauth2.googleapis.com/token")
	now := time.Now()
	claims := jwt.MapClaims{"iss": sa.ClientEmail, "sub": rc.Config("admin_email", ""), "aud": aud,
		"scope": "https://www.googleapis.com/auth/admin.reports.audit.readonly", "iat": now.Unix(), "exp": now.Add(time.Hour).Unix()}
	assertion, err := jwt.NewWithClaims(jwt.SigningMethodRS256, claims).SignedString(key)
	if err != nil {
		return err
	}
	form := url.Values{"grant_type": {"urn:ietf:params:oauth:grant-type:jwt-bearer"}, "assertion": {assertion}}
	req, _ := http.NewRequestWithContext(ctx, "POST", aud, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := rc.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	var tok struct {
		AccessToken string `json:"access_token"`
		ExpiresIn   int    `json:"expires_in"`
		Error       string `json:"error"`
		Desc        string `json:"error_description"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&tok)
	if resp.StatusCode != 200 || tok.AccessToken == "" {
		msg := "token request failed: " + firstNonEmpty(tok.Desc, tok.Error)
		if tok.Error == "unauthorized_client" {
			msg = "Google refused the service account: allow its client ID in Admin console › Security › API controls › Domain-wide delegation with the reports audit scope"
		}
		return &HTTPError{resp.StatusCode, truncate(msg, 300)}
	}
	g.token, g.exp = tok.AccessToken, time.Now().Add(time.Duration(max(tok.ExpiresIn-120, 60))*time.Second)
	return nil
}

func parseRSAKey(p string) (*rsa.PrivateKey, error) {
	block, _ := pem.Decode([]byte(p))
	if block == nil {
		return nil, fmt.Errorf("the service account's private key isn't PEM")
	}
	if k, err := x509.ParsePKCS8PrivateKey(block.Bytes); err == nil {
		if rk, ok := k.(*rsa.PrivateKey); ok {
			return rk, nil
		}
	}
	return x509.ParsePKCS1PrivateKey(block.Bytes)
}

func (g *googleWS) Pull(ctx context.Context, rc *Run) error {
	if err := g.auth(ctx, rc); err != nil {
		return err
	}
	base := strings.TrimRight(rc.Config("api_url", "https://admin.googleapis.com"), "/")
	hdr := map[string]string{"Authorization": "Bearer " + g.token}
	var cp googleCheckpoint
	_ = json.Unmarshal([]byte(rc.Checkpoint), &cp)
	if cp.Since == nil {
		cp.Since = map[string]time.Time{}
	}
	if cp.Seen == nil {
		cp.Seen = map[string]time.Time{}
	}
	var firstErr error
	for _, app := range strings.Split(rc.Config("applications", "login,admin,saml,token"), ",") {
		app = strings.TrimSpace(app)
		if app == "" {
			continue
		}
		if err := g.pullApp(ctx, rc, base, hdr, app, &cp); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	// keep the seen list to the overlap window
	cut := rc.Now().Add(-googleOverlap - time.Hour)
	for id, t := range cp.Seen {
		if t.Before(cut) {
			delete(cp.Seen, id)
		}
	}
	if len(cp.Seen) > 20000 { // very busy domains: keep the newest
		type kv struct {
			id string
			t  time.Time
		}
		all := make([]kv, 0, len(cp.Seen))
		for id, t := range cp.Seen {
			all = append(all, kv{id, t})
		}
		sort.Slice(all, func(i, j int) bool { return all[i].t.After(all[j].t) })
		cp.Seen = map[string]time.Time{}
		for _, x := range all[:20000] {
			cp.Seen[x.id] = x.t
		}
	}
	b, _ := json.Marshal(cp)
	rc.Checkpoint = string(b)
	return firstErr
}

func (g *googleWS) pullApp(ctx context.Context, rc *Run, base string, hdr map[string]string, app string, cp *googleCheckpoint) error {
	since := cp.Since[app]
	if since.IsZero() {
		since = rc.Now().Add(-24 * time.Hour)
	}
	start := since.Add(-googleOverlap)
	newest := since
	pageToken := ""
	for page := 0; page < 30; page++ {
		q := url.Values{"startTime": {start.Format(time.RFC3339)}, "maxResults": {"1000"}}
		if pageToken != "" {
			q.Set("pageToken", pageToken)
		}
		var resp map[string]any
		if err := doJSON(ctx, rc.HTTP, "GET", base+"/admin/reports/v1/activity/users/all/applications/"+url.PathEscape(app)+"?"+q.Encode(), hdr, nil, &resp); err != nil {
			return err
		}
		var evs []schema.Event
		for _, it := range list(resp, "items") {
			m := obj(it)
			t := parseTime(str(m, "id.time"))
			uid := app + ":" + str(m, "id.uniqueQualifier") + ":" + str(m, "id.time")
			if _, dup := cp.Seen[uid]; dup {
				continue
			}
			cp.Seen[uid] = t
			if t.After(newest) {
				newest = t
			}
			evs = append(evs, googleEvents(app, m)...)
		}
		if err := rc.Emit(evs); err != nil {
			return err
		}
		pageToken = str(resp, "nextPageToken")
		if pageToken == "" {
			break
		}
	}
	cp.Since[app] = newest
	return nil
}

func gparams(e map[string]any) map[string]string {
	out := map[string]string{}
	for _, p := range list(e, "parameters") {
		pm := obj(p)
		v := firstNonEmpty(str(pm, "value"), str(pm, "boolValue"), str(pm, "intValue"))
		if v == "" {
			var vs []string
			for _, x := range list(pm, "multiValue") {
				if s, ok := x.(string); ok {
					vs = append(vs, s)
				}
			}
			v = strings.Join(vs, ",")
		}
		out[str(pm, "name")] = v
	}
	return out
}

// googleEvents converts one activity (which can hold several events).
func googleEvents(app string, m map[string]any) []schema.Event {
	var out []schema.Event
	for _, e := range list(m, "events") {
		em := obj(e)
		name := str(em, "name")
		ps := gparams(em)
		ev := schema.Event{
			ID: schema.NewID(), SourceType: "google_workspace", Vendor: "Google", Product: "Workspace " + app, Action: name,
			Timestamp: parseTime(str(m, "id.time")), User: str(m, "actor.email"), SrcIP: str(m, "ipAddress"), Raw: rawJSON(m),
			Severity: schema.SevInfo, Outcome: schema.OutcomeSuccess,
		}
		ev.SetAttr("event_type", str(em, "type"))
		ev.SetAttr("caller_type", str(m, "actor.callerType"))
		switch app {
		case "login":
			ev.Category, ev.Application = schema.CatAuthentication, "Google Workspace"
			switch name {
			case "login_success":
				ev.Action = "login"
			case "login_failure":
				ev.Action, ev.Outcome, ev.Severity = "login", schema.OutcomeFailure, schema.SevLow
			case "login_challenge", "login_verification":
				ev.Action, ev.Outcome = "mfa", map[bool]string{true: schema.OutcomeFailure, false: schema.OutcomeSuccess}[ps["login_challenge_status"] == "Challenge Failed"]
			case "suspicious_login", "suspicious_login_less_secure_app", "suspicious_programmatic_login":
				ev.Severity = schema.SevHigh
				ev.AddTag("suspicious_login")
			case "gov_attack_warning", "account_disabled_hijacked", "account_disabled_password_leak":
				ev.Severity = schema.SevHigh
			case "2sv_disable", "recovery_email_edit", "recovery_phone_edit", "password_edit":
				ev.Category, ev.Severity = schema.CatAudit, schema.SevLow
				if name == "2sv_disable" {
					ev.Severity = schema.SevMedium
				}
			}
			ev.SetAttr("login_type", ps["login_type"])
			ev.SetAttr("failure_reason", ps["login_failure_type"])
			ev.SetAttr("challenge_method", ps["login_challenge_method"])
			if ps["is_suspicious"] == "true" {
				ev.Severity = max(ev.Severity, schema.SevMedium)
				ev.AddTag("suspicious_login")
			}
			ev.Message = "Google " + strings.ReplaceAll(name, "_", " ") + " for " + ev.User
		case "saml":
			ev.Category, ev.Action = schema.CatAuthentication, "login"
			ev.Application = ps["application_name"]
			if name == "login_failure" {
				ev.Outcome, ev.Severity = schema.OutcomeFailure, schema.SevLow
				ev.SetAttr("failure_reason", ps["failure_type"])
			}
			ev.Message = "SAML sign-in to " + ev.Application + " by " + ev.User
		case "token":
			ev.Category, ev.Application = schema.CatAudit, ps["app_name"]
			ev.SetAttr("scopes", ps["scope"])
			if name == "authorize" && strings.Contains(ps["scope"], "mail.google.com") {
				ev.Severity = schema.SevLow // full mailbox access granted to an app
			}
			ev.Message = "OAuth " + name + " for " + firstNonEmpty(ev.Application, ps["client_id"]) + " by " + ev.User
		default: // admin and others
			ev.Category = schema.CatAudit
			ev.TargetUser = ps["USER_EMAIL"]
			switch {
			case strings.Contains(name, "ASSIGN_ROLE") || strings.Contains(name, "GRANT_ADMIN") || name == "CHANGE_TWO_STEP_VERIFICATION_ENFORCEMENT" || name == "TOGGLE_SERVICE_ENABLED" && ps["NEW_VALUE"] == "false":
				ev.Severity = schema.SevMedium
			case strings.Contains(name, "DELETE_USER") || strings.Contains(name, "SUSPEND"):
				ev.Severity = schema.SevLow
			}
			ev.Message = "Google admin " + strings.ToLower(strings.ReplaceAll(name, "_", " ")) + " by " + ev.User
			if ev.TargetUser != "" {
				ev.Message += " on " + ev.TargetUser
			}
		}
		out = append(out, ev)
	}
	return out
}
