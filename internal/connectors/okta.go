package connectors

import (
	"context"
	"net/url"
	"strings"
	"time"

	"github.com/bhd-cap/logged/internal/schema"
)

func init() {
	Register(Spec{
		Type: "okta", Name: "Okta", Vendor: "Okta", Category: "identity",
		Description: "The Okta System Log: sign-ins, MFA challenges and changes, account lockouts, admin actions and ThreatInsight detections.",
		Fields: []Field{
			{Key: "org_url", Label: "Okta URL", Required: true, Help: "https://yourcompany.okta.com"},
			{Key: "api_token", Label: "API token", Secret: true, Required: true, Help: "From a read-only admin account"},
		},
		Permissions: []string{"Read-only administrator (API token)"}, DefaultSec: 120,
		New: func() Puller { return &okta{} },
	})
}

type okta struct{}

// The checkpoint is the System Log's polling cursor (the rel="next" link).
func (o *okta) Pull(ctx context.Context, rc *Run) error {
	base := strings.TrimRight(rc.Config("org_url", ""), "/")
	hdr := map[string]string{"Authorization": "SSWS " + rc.Secret("api_token")}
	next := ""
	if cp := rc.Checkpoint; strings.HasPrefix(cp, base+"/api/v1/logs?") {
		next = cp
	} else {
		q := url.Values{"since": {rc.Now().Add(-24 * time.Hour).Format(time.RFC3339)}, "sortOrder": {"ASCENDING"}, "limit": {"1000"}}
		next = base + "/api/v1/logs?" + q.Encode()
	}
	for page := 0; page < 20 && next != ""; page++ {
		var items []any
		h, err := doJSONH(ctx, rc.HTTP, "GET", next, hdr, nil, &items)
		if err != nil {
			return err
		}
		evs := make([]schema.Event, 0, len(items))
		for _, it := range items {
			evs = append(evs, oktaEvent(obj(it)))
		}
		if err := rc.Emit(evs); err != nil {
			return err
		}
		link := nextLink(h.Values("Link"))
		if link != "" && strings.HasPrefix(link, base+"/") {
			rc.Checkpoint = link // resume here next time, even when this page was the last
		}
		if len(items) == 0 || link == "" {
			break
		}
		next = link
	}
	return nil
}

// nextLink finds rel="next" in Link headers.
func nextLink(vals []string) string {
	for _, v := range vals {
		for _, part := range strings.Split(v, ",") {
			part = strings.TrimSpace(part)
			if strings.Contains(part, `rel="next"`) {
				if i, j := strings.Index(part, "<"), strings.Index(part, ">"); i >= 0 && j > i {
					return part[i+1 : j]
				}
			}
		}
	}
	return ""
}

func oktaEvent(m map[string]any) schema.Event {
	typ := str(m, "eventType")
	result := strings.ToUpper(str(m, "outcome.result"))
	ev := schema.Event{
		ID: schema.NewID(), SourceType: "okta", Vendor: "Okta", Product: "Okta", Category: schema.CatAudit, Action: typ,
		Timestamp: parseTime(str(m, "published")), User: str(m, "actor.alternateId"), SrcIP: str(m, "client.ipAddress"),
		SrcCountry: str(m, "client.geographicalContext.country"), Severity: schema.SevInfo, Raw: rawJSON(m),
		Message: firstNonEmpty(str(m, "displayMessage"), typ),
	}
	var targets []string
	for _, t := range list(m, "target") {
		tm := obj(t)
		if str(tm, "type") == "AppInstance" && ev.Application == "" {
			ev.Application = str(tm, "displayName")
		}
		if str(tm, "type") == "User" && ev.TargetUser == "" {
			ev.TargetUser = str(tm, "alternateId")
		}
		targets = append(targets, firstNonEmpty(str(tm, "displayName"), str(tm, "alternateId")))
	}
	switch result {
	case "SUCCESS", "ALLOW":
		ev.Outcome = schema.OutcomeSuccess
	case "FAILURE", "DENY":
		ev.Outcome = schema.OutcomeFailure
	default:
		ev.Outcome = schema.OutcomeUnknown
	}
	switch {
	case typ == "user.session.start" || strings.HasPrefix(typ, "user.authentication.") || typ == "policy.evaluate_sign_on":
		ev.Category, ev.Action = schema.CatAuthentication, "login"
		if strings.Contains(typ, "auth_via_mfa") || strings.Contains(typ, "verify") {
			ev.Action = "mfa"
		}
		if ev.Outcome == schema.OutcomeFailure {
			ev.Severity = schema.SevLow
		}
	case typ == "user.account.lock" || typ == "user.account.lock.limit":
		ev.Severity = schema.SevMedium
	case typ == "security.threat.detected" || strings.HasPrefix(typ, "security.attack."):
		ev.Severity = schema.SevHigh
	case typ == "user.mfa.factor.deactivate" || typ == "user.mfa.factor.reset_all" || typ == "user.account.privilege.grant" ||
		typ == "group.privilege.grant" || typ == "system.api_token.create" || typ == "policy.lifecycle.deactivate":
		ev.Severity = schema.SevMedium
	case typ == "user.mfa.okta_verify.deny_push" || typ == "user.mfa.factor.suspend":
		ev.Severity = schema.SevMedium
		ev.AddTag("mfa_fraud")
	}
	if ev.Outcome == schema.OutcomeFailure && ev.Category != schema.CatAuthentication {
		ev.Severity = max(ev.Severity, schema.SevLow)
	}
	if str(m, "securityContext.isProxy") == "true" {
		ev.AddTag("anonymizer")
	}
	if strings.Contains(strings.ToLower(str(m, "debugContext.debugData.threatSuspected")), "true") {
		ev.Severity = max(ev.Severity, schema.SevMedium)
		ev.AddTag("threat_suspected")
	}
	ev.SetAttr("event_uuid", str(m, "uuid"))
	ev.SetAttr("failure_reason", str(m, "outcome.reason"))
	ev.SetAttr("okta_severity", str(m, "severity"))
	ev.SetAttr("targets", strings.Join(targets, ", "))
	ev.SetAttr("user_agent", str(m, "client.userAgent.rawUserAgent"))
	ev.SetAttr("os", str(m, "client.userAgent.os"))
	ev.SetAttr("browser", str(m, "client.userAgent.browser"))
	ev.SetAttr("geo_city", str(m, "client.geographicalContext.city"))
	ev.SetAttr("geo_lat", str(m, "client.geographicalContext.geolocation.lat"))
	ev.SetAttr("geo_lon", str(m, "client.geographicalContext.geolocation.lon"))
	ev.SetAttr("as_org", str(m, "securityContext.asOrg"))
	ev.SetAttr("risk", str(m, "debugContext.debugData.risk"))
	ev.SetAttr("behaviors", str(m, "debugContext.debugData.behaviors"))
	ev.SetAttr("credential_type", str(m, "authenticationContext.credentialType"))
	return ev
}
