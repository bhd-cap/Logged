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
		Type: "sentinelone", Name: "SentinelOne", Vendor: "SentinelOne", Category: "edr", MultiTenant: true, OrgLabel: "Site",
		Description: "Threats (detections, mitigation status, MITRE indicators) from the SentinelOne Management API v2.1. One MSP/account token can cover every client site.",
		Fields: []Field{
			{Key: "base_url", Label: "Console URL", Required: true, Help: "e.g. https://usea1-partners.sentinelone.net"},
			{Key: "api_token", Label: "API token", Secret: true, Required: true, Help: "Service user token with Viewer role (Threats: view)"},
			{Key: "org_key", Label: "Map tenants by", Default: "site", Help: "site or account"},
		},
		Permissions: []string{"Threats: View"}, DefaultSec: 120,
		New: func() Puller { return &sentinelOne{} },
	})
}

type sentinelOne struct{}

func (s *sentinelOne) Pull(ctx context.Context, rc *Run) error {
	base := strings.TrimRight(rc.Config("base_url", ""), "/")
	hdr := map[string]string{"Authorization": "ApiToken " + rc.Secret("api_token")}
	since := parseTime(rc.Checkpoint)
	if since.IsZero() {
		since = rc.Now().Add(-24 * time.Hour)
	}
	maxSeen := since
	cursor := ""
	for page := 0; page < 50; page++ {
		q := url.Values{}
		q.Set("updatedAt__gt", since.Format(time.RFC3339Nano))
		q.Set("limit", "500")
		q.Set("sortBy", "updatedAt")
		q.Set("sortOrder", "asc")
		if cursor != "" {
			q.Set("cursor", cursor)
		}
		var resp map[string]any
		if err := doJSON(ctx, rc.HTTP, "GET", base+"/web/api/v2.1/threats?"+q.Encode(), hdr, nil, &resp); err != nil {
			return err
		}
		var evs []schema.Event
		for _, item := range list(resp, "data") {
			t := obj(item)
			ev := s1Event(t, rc.Config("org_key", "site"))
			if ts := parseTime(str(t, "threatInfo.updatedAt")); ts.After(maxSeen) {
				maxSeen = ts
			}
			evs = append(evs, ev)
		}
		if err := rc.Emit(evs); err != nil {
			return err
		}
		cursor = str(resp, "pagination.nextCursor")
		if cursor == "" {
			break
		}
	}
	rc.Checkpoint = maxSeen.Format(time.RFC3339Nano)
	return nil
}

func s1Event(t map[string]any, orgKey string) schema.Event {
	ti := obj(t["threatInfo"])
	ar := obj(t["agentRealtimeInfo"])
	ad := obj(t["agentDetectionInfo"])
	ev := schema.Event{
		ID: schema.NewID(), SourceType: "sentinelone", Vendor: "SentinelOne", Product: "Singularity", Category: schema.CatAlert,
		Timestamp: parseTime(str(ti, "createdAt")), Action: "alert",
		Host: str(ar, "agentComputerName"), SrcIP: str(ad, "agentIpV4"),
		User:       firstNonEmpty(str(ad, "agentLastLoggedInUserName"), str(ti, "processUser")),
		UserDomain: str(ad, "agentDomain"),
		Signature:  firstNonEmpty(str(ti, "threatName"), "SentinelOne threat"), SignatureID: str(t, "id"),
		FileHash: firstNonEmpty(str(ti, "sha256"), str(ti, "sha1"), str(ti, "md5")), FilePath: str(ti, "filePath"),
		Process: str(ti, "originatorProcess"),
		Raw:     rawJSON(t),
	}
	if ev.SrcIP == "" {
		if ips := list(ar, "networkInterfaces"); len(ips) > 0 {
			if inet := list(obj(ips[0]), "inet"); len(inet) > 0 {
				ev.SrcIP, _ = inet[0].(string)
			}
		}
	}
	conf := strings.ToLower(str(ti, "confidenceLevel"))
	mit := strings.ToLower(str(ti, "mitigationStatus"))
	verdict := strings.ToLower(str(ti, "analystVerdict"))
	switch {
	case verdict == "false_positive":
		ev.Severity = schema.SevInfo
	case conf == "malicious" && (mit == "not_mitigated" || mit == "active" || mit == "mitigation_failed"):
		ev.Severity = schema.SevCritical
	case conf == "malicious":
		ev.Severity = schema.SevHigh
	case conf == "suspicious":
		ev.Severity = schema.SevMedium
	default:
		ev.Severity = schema.SevLow
	}
	ev.Message = strings.TrimSpace(str(ti, "classification") + " " + ev.Signature + " (" + conf + ", " + firstNonEmpty(mit, "unknown") + ")")
	ev.SetAttr("alert_id", str(t, "id"))
	ev.SetAttr("mitigation_status", mit)
	ev.SetAttr("confidence", conf)
	ev.SetAttr("classification", str(ti, "classification"))
	ev.SetAttr("analyst_verdict", verdict)
	ev.SetAttr("incident_status", str(ti, "incidentStatus"))
	ev.SetAttr("storyline", str(ti, "storyline"))
	ev.SetAttr("os", str(ar, "agentOsName"))
	ev.SetAttr("agent_id", str(ar, "agentId"))
	var tactics, techniques []string
	for _, ind := range list(t, "indicators") {
		for _, tac := range list(obj(ind), "tactics") {
			tactics = append(tactics, str(obj(tac), "name"))
			for _, tech := range list(obj(tac), "techniques") {
				techniques = append(techniques, str(obj(tech), "name"))
			}
		}
	}
	ev.SetAttr("mitre_tactic", strings.Join(dedupStr(tactics), ","))
	ev.SetAttr("mitre_technique", strings.Join(dedupStr(techniques), ","))
	if orgKey == "account" {
		ev.SetAttr(AttrOrgID, str(ar, "accountId"))
		ev.SetAttr(AttrOrgName, str(ar, "accountName"))
	} else {
		ev.SetAttr(AttrOrgID, str(ar, "siteId"))
		ev.SetAttr(AttrOrgName, str(ar, "siteName"))
	}
	return ev
}

func dedupStr(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		if s != "" && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}
