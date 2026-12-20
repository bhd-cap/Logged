package connectors

import (
	"context"
	"encoding/base64"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/bhd-cap/logged/internal/schema"
)

func init() {
	Register(Spec{
		Type: "huntress", Name: "Huntress", Vendor: "Huntress", Category: "mdr", MultiTenant: true, OrgLabel: "Organization",
		Description: "Huntress incident reports (EDR, ITDR/M365, SIEM) via the Huntress REST API. One account key covers every organization.",
		Fields: []Field{
			{Key: "base_url", Label: "API URL", Default: "https://api.huntress.io"},
			{Key: "api_key", Label: "API key", Secret: true, Required: true},
			{Key: "api_secret", Label: "API secret", Secret: true, Required: true},
		},
		DefaultSec: 300,
		New:        func() Puller { return &huntress{orgs: map[string]string{}, agents: map[string]string{}} },
	})
}

type huntress struct {
	orgs   map[string]string
	agents map[string]string
}

var reHuntressHost = regexp.MustCompile(`(?i)\bon\s+([A-Za-z0-9][A-Za-z0-9._-]{1,62})`)

func (h *huntress) Pull(ctx context.Context, rc *Run) error {
	base := strings.TrimRight(rc.Config("base_url", "https://api.huntress.io"), "/")
	auth := base64.StdEncoding.EncodeToString([]byte(rc.Secret("api_key") + ":" + rc.Secret("api_secret")))
	hdr := map[string]string{"Authorization": "Basic " + auth}
	since := parseTime(rc.Checkpoint)
	if since.IsZero() {
		since = rc.Now().Add(-7 * 24 * time.Hour)
	}
	maxSeen := since
	// Organization names for mapping UI (best effort).
	if err := h.loadOrgs(ctx, rc, base, hdr); err != nil {
		return err
	}
	token := ""
	for page := 0; page < 100; page++ {
		q := url.Values{}
		q.Set("updated_at_min", since.Format(time.RFC3339))
		q.Set("limit", "500")
		if token != "" {
			q.Set("page_token", token)
		}
		var resp map[string]any
		if err := doJSON(ctx, rc.HTTP, "GET", base+"/v1/incident_reports?"+q.Encode(), hdr, nil, &resp); err != nil {
			return err
		}
		var evs []schema.Event
		for _, item := range list(resp, "incident_reports") {
			r := obj(item)
			if ts := parseTime(str(r, "updated_at")); ts.After(maxSeen) {
				maxSeen = ts
			}
			ev := h.event(ctx, rc, base, hdr, r)
			evs = append(evs, ev)
		}
		if err := rc.Emit(evs); err != nil {
			return err
		}
		token = str(resp, "pagination.next_page_token")
		if token == "" {
			break
		}
	}
	rc.Checkpoint = maxSeen.Format(time.RFC3339)
	return nil
}

func (h *huntress) loadOrgs(ctx context.Context, rc *Run, base string, hdr map[string]string) error {
	if len(h.orgs) > 0 {
		return nil
	}
	token := ""
	for page := 0; page < 50; page++ {
		q := url.Values{"limit": {"500"}}
		if token != "" {
			q.Set("page_token", token)
		}
		var resp map[string]any
		if err := doJSON(ctx, rc.HTTP, "GET", base+"/v1/organizations?"+q.Encode(), hdr, nil, &resp); err != nil {
			return err
		}
		for _, o := range list(resp, "organizations") {
			m := obj(o)
			h.orgs[str(m, "id")] = str(m, "name")
		}
		token = str(resp, "pagination.next_page_token")
		if token == "" {
			break
		}
	}
	return nil
}

func (h *huntress) hostFor(ctx context.Context, rc *Run, base string, hdr map[string]string, agentID string) string {
	if agentID == "" {
		return ""
	}
	if v, ok := h.agents[agentID]; ok {
		return v
	}
	var resp map[string]any
	if err := doJSON(ctx, rc.HTTP, "GET", base+"/v1/agents/"+url.PathEscape(agentID), hdr, nil, &resp); err == nil {
		h.agents[agentID] = firstNonEmpty(str(resp, "agent.hostname"), str(resp, "hostname"))
	} else {
		h.agents[agentID] = ""
	}
	return h.agents[agentID]
}

func (h *huntress) event(ctx context.Context, rc *Run, base string, hdr map[string]string, r map[string]any) schema.Event {
	subject := str(r, "subject")
	ev := schema.Event{
		ID: schema.NewID(), SourceType: "huntress", Vendor: "Huntress", Product: "Huntress " + strings.Title(str(r, "platform")), //nolint:staticcheck
		Category: schema.CatAlert, Action: "alert", Timestamp: parseTime(firstNonEmpty(str(r, "sent_at"), str(r, "created_at"), str(r, "updated_at"))),
		Signature: firstNonEmpty(subject, "Huntress incident"), SignatureID: str(r, "id"),
		Message: firstNonEmpty(str(r, "summary"), subject), Raw: rawJSON(r),
	}
	switch strings.ToLower(str(r, "severity")) {
	case "critical":
		ev.Severity = schema.SevCritical
	case "high":
		ev.Severity = schema.SevHigh
	case "low":
		ev.Severity = schema.SevLow
	default:
		ev.Severity = schema.SevMedium
	}
	agentID := str(r, "agent_id")
	ev.Host = h.hostFor(ctx, rc, base, hdr, agentID)
	if ev.Host == "" {
		if m := reHuntressHost.FindStringSubmatch(subject); m != nil {
			ev.Host = m[1]
		}
	}
	if u := firstNonEmpty(str(r, "user_identity"), str(r, "identity")); u != "" {
		ev.User = u
	}
	status := strings.ToLower(str(r, "status"))
	ev.SetAttr("alert_id", str(r, "id"))
	ev.SetAttr("status", status)
	ev.SetAttr("platform", str(r, "platform"))
	ev.SetAttr("agent_id", agentID)
	var types []string
	for _, t := range list(r, "indicator_types") {
		if s, ok := t.(string); ok {
			types = append(types, s)
		}
	}
	ev.SetAttr("indicator_types", strings.Join(types, ","))
	if status == "closed" || status == "dismissed" {
		ev.Severity = min(ev.Severity, schema.SevLow) // historical/closed reports stay searchable but don't page
		ev.AddTag("closed")
	}
	org := str(r, "organization_id")
	ev.SetAttr(AttrOrgID, org)
	ev.SetAttr(AttrOrgName, firstNonEmpty(h.orgs[org], "org "+org))
	_ = strconv.Itoa
	return ev
}
