package connectors

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/bhd-cap/logged/internal/meta"
	"github.com/bhd-cap/logged/internal/schema"
)

func init() {
	Register(Spec{
		Type: "entra_id", Name: "Microsoft Entra ID & Defender", Vendor: "Microsoft", Category: "identity",
		Description: "Entra ID sign-in and directory audit logs plus Microsoft Defender XDR alerts (alerts_v2) via Microsoft Graph. Uses BlackHawk's multi-tenant app after the client admin consents; only the client's directory ID is needed.",
		Fields: []Field{
			{Key: "directory_id", Label: "Client directory (tenant) ID", Required: true},
			{Key: "client_id", Label: "App client ID", Help: "Leave blank to use the platform's multi-tenant app"},
			{Key: "client_secret", Label: "App client secret", Secret: true, Help: "Leave blank to use the platform's multi-tenant app"},
			{Key: "collect", Label: "Collect", Default: "signins,audits,alerts,directory", Help: "Comma list: signins, audits, alerts, directory (users and admin roles, every 6 hours)"},
			{Key: "graph_url", Label: "Graph URL", Default: "https://graph.microsoft.com"},
			{Key: "login_url", Label: "Login URL", Default: "https://login.microsoftonline.com"},
		},
		Permissions: []string{"AuditLog.Read.All", "Directory.Read.All (users and admin roles)", "SecurityAlert.Read.All (Defender alerts)", "Entra ID P1/P2 for sign-in logs and last sign-in times"},
		DefaultSec:  300,
		New:         func() Puller { return &entra{} },
	})
}

type entra struct {
	token string
	exp   time.Time
}

type entraCheckpoint struct {
	SignIns   time.Time `json:"signins"`
	Audits    time.Time `json:"audits"`
	Alerts    time.Time `json:"alerts"`
	Directory time.Time `json:"directory,omitzero"` // last directory sync
}

// entraDirectoryEvery spaces out directory syncs (users rarely change).
const entraDirectoryEvery = 6 * time.Hour

func (e *entra) auth(ctx context.Context, rc *Run) error {
	if e.token != "" && time.Now().Before(e.exp) {
		return nil
	}
	login := strings.TrimRight(rc.Config("login_url", "https://login.microsoftonline.com"), "/")
	graph := strings.TrimRight(rc.Config("graph_url", "https://graph.microsoft.com"), "/")
	clientID := firstNonEmpty(rc.Config("client_id", ""), rc.Secret("client_id"))
	form := url.Values{"grant_type": {"client_credentials"}, "client_id": {clientID}, "client_secret": {rc.Secret("client_secret")}, "scope": {graph + "/.default"}}
	req, _ := http.NewRequestWithContext(ctx, "POST", login+"/"+url.PathEscape(rc.Config("directory_id", ""))+"/oauth2/v2.0/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := rc.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	var tok struct {
		AccessToken string `json:"access_token"`
		ExpiresIn   int    `json:"expires_in"`
		Error       string `json:"error_description"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&tok)
	if resp.StatusCode != 200 || tok.AccessToken == "" {
		return &HTTPError{resp.StatusCode, truncate("token request failed: "+tok.Error, 300)}
	}
	e.token = tok.AccessToken
	e.exp = time.Now().Add(time.Duration(max(tok.ExpiresIn-120, 60)) * time.Second)
	return nil
}

func (e *entra) Pull(ctx context.Context, rc *Run) error {
	if err := e.auth(ctx, rc); err != nil {
		return err
	}
	var cp entraCheckpoint
	_ = json.Unmarshal([]byte(rc.Checkpoint), &cp)
	def := rc.Now().Add(-24 * time.Hour)
	for _, t := range []*time.Time{&cp.SignIns, &cp.Audits, &cp.Alerts} {
		if t.IsZero() {
			*t = def
		}
	}
	graph := strings.TrimRight(rc.Config("graph_url", "https://graph.microsoft.com"), "/")
	collect := rc.Config("collect", "signins,audits,alerts,directory")
	var errs []string
	if strings.Contains(collect, "signins") {
		if t, err := e.page(ctx, rc, graph+"/v1.0/auditLogs/signIns?$top=500&$filter="+url.QueryEscape("createdDateTime gt "+cp.SignIns.Format(time.RFC3339)), "createdDateTime", entraSignIn); err != nil {
			errs = append(errs, "signins: "+err.Error())
		} else if t.After(cp.SignIns) {
			cp.SignIns = t
		}
	}
	if strings.Contains(collect, "audits") {
		if t, err := e.page(ctx, rc, graph+"/v1.0/auditLogs/directoryAudits?$top=500&$filter="+url.QueryEscape("activityDateTime gt "+cp.Audits.Format(time.RFC3339)), "activityDateTime", entraAudit); err != nil {
			errs = append(errs, "audits: "+err.Error())
		} else if t.After(cp.Audits) {
			cp.Audits = t
		}
	}
	if strings.Contains(collect, "alerts") {
		if t, err := e.page(ctx, rc, graph+"/v1.0/security/alerts_v2?$top=500&$filter="+url.QueryEscape("lastUpdateDateTime gt "+cp.Alerts.Format(time.RFC3339)), "lastUpdateDateTime", defenderAlert); err != nil {
			errs = append(errs, "alerts: "+err.Error())
		} else if t.After(cp.Alerts) {
			cp.Alerts = t
		}
	}
	if strings.Contains(collect, "directory") && rc.Now().Sub(cp.Directory) >= entraDirectoryEvery {
		if err := e.directory(ctx, rc, graph); err != nil {
			errs = append(errs, "directory: "+err.Error())
		} else {
			cp.Directory = rc.Now()
		}
	}
	b, _ := json.Marshal(cp)
	rc.Checkpoint = string(b)
	if len(errs) > 0 {
		return &HTTPError{0, strings.Join(errs, "; ")}
	}
	return nil
}

// entraPrivilegedRoles are the admin roles that can take over a tenant or
// its data; members of these count as privileged accounts.
var entraPrivilegedRoles = map[string]bool{
	"Global Administrator": true, "Privileged Role Administrator": true, "Privileged Authentication Administrator": true,
	"Security Administrator": true, "Exchange Administrator": true, "SharePoint Administrator": true, "User Administrator": true,
	"Authentication Administrator": true, "Application Administrator": true, "Cloud Application Administrator": true,
	"Conditional Access Administrator": true, "Intune Administrator": true, "Hybrid Identity Administrator": true,
	"Helpdesk Administrator": true, "Teams Administrator": true, "Compliance Administrator": true, "Partner Tier2 Support": true,
}

// directory syncs users and admin-role membership into Logged's account list.
func (e *entra) directory(ctx context.Context, rc *Run, graph string) error {
	hdr := map[string]string{"Authorization": "Bearer " + e.token}
	roles := map[string][]string{} // user id -> privileged roles
	u := graph + "/v1.0/directoryRoles?$expand=members($select=id)"
	for page := 0; page < 20 && u != ""; page++ {
		var resp map[string]any
		if err := doJSON(ctx, rc.HTTP, "GET", u, hdr, nil, &resp); err != nil {
			return err
		}
		for _, r := range list(resp, "value") {
			name := str(obj(r), "displayName")
			if !entraPrivilegedRoles[name] {
				continue
			}
			for _, m := range list(obj(r), "members") {
				if t := str(obj(m), "@odata.type"); t != "" && t != "#microsoft.graph.user" {
					continue // role-assignable groups and service principals
				}
				id := str(obj(m), "id")
				roles[id] = append(roles[id], name)
			}
		}
		u, _ = resp["@odata.nextLink"].(string)
	}
	sel := "id,userPrincipalName,mail,displayName,accountEnabled,createdDateTime,userType,lastPasswordChangeDateTime"
	withSignIn := true
	u = graph + "/v1.0/users?$top=999&$select=" + sel + ",signInActivity"
	var ids []meta.Identity
	for page := 0; page < 100 && u != ""; page++ {
		var resp map[string]any
		if err := doJSON(ctx, rc.HTTP, "GET", u, hdr, nil, &resp); err != nil {
			var he *HTTPError
			if page == 0 && withSignIn && errors.As(err, &he) && (he.Status == 403 || he.Status == 400) {
				withSignIn = false // last sign-in needs Entra ID P1 and AuditLog.Read.All; sync without it
				u = graph + "/v1.0/users?$top=999&$select=" + sel
				page--
				continue
			}
			return err
		}
		for _, item := range list(resp, "value") {
			m := obj(item)
			id := meta.Identity{ExternalID: str(m, "id"), UPN: str(m, "userPrincipalName"), Email: str(m, "mail"), DisplayName: str(m, "displayName"),
				Enabled: str(m, "accountEnabled") == "true", Kind: strings.ToLower(str(m, "userType")), Created: parseTime(str(m, "createdDateTime")),
				PasswordSet: parseTime(str(m, "lastPasswordChangeDateTime")),
				LastLogon:   latest(parseTime(str(m, "signInActivity.lastSuccessfulSignInDateTime")), parseTime(str(m, "signInActivity.lastSignInDateTime")))}
			if r := roles[id.ExternalID]; len(r) > 0 {
				id.Privileged, id.PrivilegedVia = true, r
			}
			ids = append(ids, id)
		}
		u, _ = resp["@odata.nextLink"].(string)
	}
	return rc.SyncDirectory(ctx, "entra", strings.ToLower(rc.Config("directory_id", "")), ids)
}

func latest(a, b time.Time) time.Time {
	if b.After(a) {
		return b
	}
	return a
}

func (e *entra) page(ctx context.Context, rc *Run, u, tsField string, conv func(map[string]any) schema.Event) (time.Time, error) {
	var maxSeen time.Time
	for page := 0; page < 40 && u != ""; page++ {
		var resp map[string]any
		if err := doJSON(ctx, rc.HTTP, "GET", u, map[string]string{"Authorization": "Bearer " + e.token}, nil, &resp); err != nil {
			return maxSeen, err
		}
		var evs []schema.Event
		for _, item := range list(resp, "value") {
			m := obj(item)
			if t := parseTime(str(m, tsField)); t.After(maxSeen) {
				maxSeen = t
			}
			evs = append(evs, conv(m))
		}
		if err := rc.Emit(evs); err != nil {
			return maxSeen, err
		}
		u, _ = resp["@odata.nextLink"].(string)
	}
	return maxSeen, nil
}

// Entra error codes that are interrupts (MFA prompt, KMSI, device auth), not failures.
var entraInterrupts = map[string]bool{"50074": true, "50076": true, "50140": true, "50125": true, "50072": true, "16000": true,
	"50097": true, "50129": true, "81010": true, "50199": true, "52004": true, "65001": true, "50079": true, "530032": true}

func entraSignIn(m map[string]any) schema.Event {
	code := str(m, "status.errorCode")
	ev := schema.Event{
		ID: schema.NewID(), SourceType: "entra_id", Vendor: "Microsoft", Product: "Entra ID", Category: schema.CatAuthentication, Action: "login",
		Timestamp: parseTime(str(m, "createdDateTime")), User: str(m, "userPrincipalName"), SrcIP: str(m, "ipAddress"),
		Application: str(m, "appDisplayName"), SrcCountry: str(m, "location.countryOrRegion"), Host: str(m, "deviceDetail.displayName"),
		Raw: rawJSON(m),
	}
	switch {
	case code == "0" || code == "":
		ev.Outcome = schema.OutcomeSuccess
	case entraInterrupts[code]:
		ev.Outcome = schema.OutcomeUnknown
		ev.AddTag("interrupted")
	default:
		ev.Outcome = schema.OutcomeFailure
		ev.Severity = schema.SevLow
	}
	ev.Message = "Sign-in to " + ev.Application + " by " + ev.User
	if r := str(m, "status.failureReason"); r != "" && ev.Outcome != schema.OutcomeSuccess {
		ev.Message += ": " + r
		ev.SetAttr("failure_reason", r)
	}
	risk := strings.ToLower(firstNonEmpty(str(m, "riskLevelDuringSignIn"), str(m, "riskLevelAggregated")))
	if risk == "none" || risk == "hidden" {
		risk = ""
	}
	ev.SetAttr("result_code", code)
	ev.SetAttr("risk_level", risk)
	ev.SetAttr("risk_state", str(m, "riskState"))
	ev.SetAttr("client_app", str(m, "clientAppUsed"))
	ev.SetAttr("conditional_access", str(m, "conditionalAccessStatus"))
	ev.SetAttr("interactive", str(m, "isInteractive"))
	ev.SetAttr("auth_requirement", str(m, "authenticationRequirement"))
	ev.SetAttr("geo_city", str(m, "location.city"))
	ev.SetAttr("geo_lat", str(m, "location.geoCoordinates.latitude"))
	ev.SetAttr("geo_lon", str(m, "location.geoCoordinates.longitude"))
	ev.SetAttr("os", str(m, "deviceDetail.operatingSystem"))
	ev.SetAttr("browser", str(m, "deviceDetail.browser"))
	ev.SetAttr("user_id", str(m, "userId"))
	if risk == "high" {
		ev.Severity = max(ev.Severity, schema.SevMedium)
	}
	return ev
}

func entraAudit(m map[string]any) schema.Event {
	activity := str(m, "activityDisplayName")
	cat := str(m, "category")
	ev := schema.Event{
		ID: schema.NewID(), SourceType: "entra_id", Vendor: "Microsoft", Product: "Entra ID", Timestamp: parseTime(str(m, "activityDateTime")),
		Action: strings.ToLower(activity), User: firstNonEmpty(str(m, "initiatedBy.user.userPrincipalName"), str(m, "initiatedBy.app.displayName")),
		SrcIP: str(m, "initiatedBy.user.ipAddress"), Raw: rawJSON(m),
	}
	switch cat {
	case "UserManagement", "GroupManagement", "RoleManagement", "DirectoryManagement":
		ev.Category = schema.CatIAM
	case "ApplicationManagement", "Policy", "Authentication", "Authorization":
		ev.Category = schema.CatAudit
	default:
		ev.Category = schema.CatAudit
	}
	if strings.EqualFold(str(m, "result"), "success") {
		ev.Outcome = schema.OutcomeSuccess
	} else {
		ev.Outcome = schema.OutcomeFailure
	}
	targets := list(m, "targetResources")
	var names []string
	for i, t := range targets {
		tm := obj(t)
		n := firstNonEmpty(str(tm, "userPrincipalName"), str(tm, "displayName"))
		names = append(names, n)
		if i == 0 && str(tm, "type") == "User" {
			ev.TargetUser = n
		}
		if str(tm, "type") == "Role" || strings.Contains(strings.ToLower(activity), "role") {
			for _, mp := range list(tm, "modifiedProperties") {
				mpm := obj(mp)
				if str(mpm, "displayName") == "Role.DisplayName" {
					ev.SetAttr("role", strings.Trim(str(mpm, "newValue"), `"`))
				}
			}
		}
	}
	if ev.TargetUser == "" && len(names) > 0 {
		ev.TargetUser = names[0]
	}
	ev.Message = activity + ": " + strings.Join(names, ", ")
	ev.SetAttr("audit_category", cat)
	ev.SetAttr("logged_by", str(m, "loggedByService"))
	if r := ev.Attrs["role"]; strings.Contains(strings.ToLower(r), "admin") {
		ev.Severity = schema.SevMedium
		ev.AddTag("privileged_role")
	}
	return ev
}

func defenderAlert(m map[string]any) schema.Event {
	ev := schema.Event{
		ID: schema.NewID(), SourceType: "m365_defender", Vendor: "Microsoft", Product: firstNonEmpty(str(m, "serviceSource"), "Defender XDR"),
		Category: schema.CatAlert, Action: "alert", Timestamp: parseTime(firstNonEmpty(str(m, "createdDateTime"), str(m, "lastUpdateDateTime"))),
		Signature: str(m, "title"), SignatureID: str(m, "id"), Message: firstNonEmpty(str(m, "description"), str(m, "title")),
		Severity: schema.ParseSeverity(str(m, "severity")), Raw: rawJSON(m),
	}
	if ev.Severity == schema.SevInfo && strings.EqualFold(str(m, "severity"), "low") {
		ev.Severity = schema.SevLow
	}
	for _, ev0 := range list(m, "evidence") {
		x := obj(ev0)
		switch {
		case str(x, "deviceDnsName") != "" && ev.Host == "":
			ev.Host = str(x, "deviceDnsName")
		case str(x, "userAccount.userPrincipalName") != "" && ev.User == "":
			ev.User = str(x, "userAccount.userPrincipalName")
		case str(x, "ipAddress") != "" && ev.SrcIP == "":
			ev.SrcIP = str(x, "ipAddress")
		case str(x, "imageFile.sha256") != "" && ev.FileHash == "":
			ev.FileHash = str(x, "imageFile.sha256")
		}
	}
	var techs []string
	for _, t := range list(m, "mitreTechniques") {
		if s, ok := t.(string); ok {
			techs = append(techs, s)
		}
	}
	ev.SetAttr("alert_id", str(m, "id"))
	ev.SetAttr("status", str(m, "status"))
	ev.SetAttr("category", str(m, "category"))
	ev.SetAttr("detection_source", str(m, "detectionSource"))
	ev.SetAttr("mitre_technique", strings.Join(techs, ","))
	ev.SetAttr("mitre_tactic", strings.ToLower(str(m, "category")))
	ev.SetAttr("portal_url", str(m, "alertWebUrl"))
	if st := strings.ToLower(str(m, "status")); st == "resolved" {
		ev.Severity = min(ev.Severity, schema.SevLow)
		ev.AddTag("closed")
	}
	return ev
}
