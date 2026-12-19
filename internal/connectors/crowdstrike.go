package connectors

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/bhd-cap/logged/internal/schema"
)

func init() {
	Register(Spec{
		Type: "crowdstrike", Name: "CrowdStrike Falcon", Vendor: "CrowdStrike", Category: "edr", MultiTenant: true, OrgLabel: "CID",
		Description: "Falcon alerts (endpoint, identity, cloud and OverWatch detections) from the Alerts API v2. A Flight Control parent API client covers every child CID; map each CID to a client.",
		Fields: []Field{
			{Key: "base_url", Label: "API URL", Default: "https://api.crowdstrike.com", Help: "US-1 api.crowdstrike.com, US-2 api.us-2.crowdstrike.com, EU-1 api.eu-1.crowdstrike.com, GovCloud api.laggar.gcw.crowdstrike.com"},
			{Key: "client_id", Label: "API client ID", Required: true},
			{Key: "client_secret", Label: "API client secret", Secret: true, Required: true},
			{Key: "member_cid", Label: "Member CID", Help: "Optional: read one child CID with the parent's API client"},
		},
		Permissions: []string{"Alerts: Read", "Flight Control: Read (optional, names child CIDs)"}, DefaultSec: 120,
		New: func() Puller { return &crowdStrike{} },
	})
}

type crowdStrike struct {
	token string
	exp   time.Time
	names map[string]string
}

func (c *crowdStrike) auth(ctx context.Context, rc *Run, base string) error {
	if c.token != "" && time.Now().Before(c.exp) {
		return nil
	}
	form := url.Values{"client_id": {rc.Config("client_id", rc.Secret("client_id"))}, "client_secret": {rc.Secret("client_secret")}}
	if m := rc.Config("member_cid", ""); m != "" {
		form.Set("member_cid", m)
	}
	req, _ := http.NewRequestWithContext(ctx, "POST", base+"/oauth2/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	resp, err := rc.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	var tok struct {
		AccessToken string `json:"access_token"`
		ExpiresIn   int    `json:"expires_in"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&tok)
	if resp.StatusCode >= 300 || tok.AccessToken == "" {
		return &HTTPError{resp.StatusCode, "token request failed: check the API client ID and secret, and the API URL for your cloud"}
	}
	c.token, c.exp = tok.AccessToken, time.Now().Add(time.Duration(max(tok.ExpiresIn-120, 60))*time.Second)
	return nil
}

// childNames maps child CIDs to names when the API client can read Flight Control.
func (c *crowdStrike) childNames(ctx context.Context, rc *Run, base string, hdr map[string]string) {
	if c.names != nil {
		return
	}
	c.names = map[string]string{}
	var ids struct {
		Resources []string `json:"resources"`
	}
	if doJSON(ctx, rc.HTTP, "GET", base+"/mssp/queries/children/v1?limit=500", hdr, nil, &ids) != nil || len(ids.Resources) == 0 {
		return
	}
	q := url.Values{}
	for _, id := range ids.Resources {
		q.Add("ids", id)
	}
	var kids map[string]any
	if doJSON(ctx, rc.HTTP, "GET", base+"/mssp/entities/children/v2?"+q.Encode(), hdr, nil, &kids) != nil {
		return
	}
	for _, k := range list(kids, "resources") {
		c.names[strings.ToLower(str(obj(k), "child_cid"))] = str(obj(k), "name")
	}
}

func (c *crowdStrike) Pull(ctx context.Context, rc *Run) error {
	base := strings.TrimRight(rc.Config("base_url", "https://api.crowdstrike.com"), "/")
	if err := c.auth(ctx, rc, base); err != nil {
		return err
	}
	hdr := map[string]string{"Authorization": "Bearer " + c.token}
	c.childNames(ctx, rc, base, hdr)
	since := parseTime(rc.Checkpoint)
	if since.IsZero() {
		since = rc.Now().Add(-24 * time.Hour)
	}
	maxSeen := since
	filter := "updated_timestamp:>'" + since.Format(time.RFC3339Nano) + "'"
	for offset, page := 0, 0; page < 20; page++ {
		q := url.Values{"filter": {filter}, "sort": {"updated_timestamp.asc"}, "limit": {"500"}, "offset": {strconv.Itoa(offset)}}
		var ids map[string]any
		if err := doJSON(ctx, rc.HTTP, "GET", base+"/alerts/queries/alerts/v2?"+q.Encode(), hdr, nil, &ids); err != nil {
			return err
		}
		var cids []string
		for _, id := range list(ids, "resources") {
			if s, ok := id.(string); ok {
				cids = append(cids, s)
			}
		}
		if len(cids) == 0 {
			break
		}
		var ents map[string]any
		if err := doJSON(ctx, rc.HTTP, "POST", base+"/alerts/entities/alerts/v2", hdr, map[string]any{"composite_ids": cids}, &ents); err != nil {
			return err
		}
		var evs []schema.Event
		for _, a := range list(ents, "resources") {
			m := obj(a)
			if ts := parseTime(str(m, "updated_timestamp")); ts.After(maxSeen) {
				maxSeen = ts
			}
			evs = append(evs, c.event(m))
		}
		if err := rc.Emit(evs); err != nil {
			return err
		}
		offset += len(cids)
		total, _ := strconv.Atoi(str(ids, "meta.pagination.total"))
		if offset >= total || offset >= 10000 {
			break
		}
	}
	rc.Checkpoint = maxSeen.Format(time.RFC3339Nano)
	return nil
}

func (c *crowdStrike) event(m map[string]any) schema.Event {
	dev := obj(m["device"])
	ev := schema.Event{
		ID: schema.NewID(), SourceType: "crowdstrike", Vendor: "CrowdStrike", Product: "Falcon", Category: schema.CatAlert, Action: "alert",
		Timestamp: parseTime(firstNonEmpty(str(m, "timestamp"), str(m, "created_timestamp"))),
		Host:      firstNonEmpty(str(dev, "hostname"), str(m, "hostname")), SrcIP: str(dev, "local_ip"),
		User:      str(m, "user_name"), Signature: firstNonEmpty(str(m, "display_name"), str(m, "name"), "Falcon alert"), SignatureID: str(m, "composite_id"),
		FileHash: firstNonEmpty(str(m, "sha256"), str(m, "md5")), FilePath: str(m, "filepath"), Process: str(m, "filename"), CommandLine: str(m, "cmdline"),
		Raw: rawJSON(m),
	}
	sev, _ := strconv.Atoi(str(m, "severity"))
	switch name := strings.ToLower(str(m, "severity_name")); {
	case name == "critical" || sev >= 90:
		ev.Severity = schema.SevCritical
	case name == "high" || sev >= 70:
		ev.Severity = schema.SevHigh
	case name == "medium" || sev >= 50:
		ev.Severity = schema.SevMedium
	case name == "low" || sev >= 20:
		ev.Severity = schema.SevLow
	default:
		ev.Severity = schema.SevInfo
	}
	status := str(m, "status")
	ev.Message = strings.TrimSpace(ev.Signature + ": " + firstNonEmpty(str(m, "description"), str(m, "pattern_disposition_description")))
	ev.SetAttr("alert_id", str(m, "composite_id"))
	ev.SetAttr("product", str(m, "product"))
	ev.SetAttr("status", status)
	ev.SetAttr("mitre_tactic", str(m, "tactic"))
	ev.SetAttr("mitre_technique", firstNonEmpty(str(m, "technique_id"), str(m, "technique")))
	ev.SetAttr("disposition", str(m, "pattern_disposition_description"))
	ev.SetAttr("parent_process", str(m, "parent_details.filename"))
	ev.SetAttr("external_ip", str(dev, "external_ip"))
	ev.SetAttr("os", str(dev, "platform_name"))
	ev.SetAttr("agent_id", str(dev, "device_id"))
	ev.SetAttr("console_link", str(m, "falcon_host_link"))
	if status == "closed" {
		ev.AddTag("closed_in_console")
	}
	cid := strings.ToLower(str(m, "cid"))
	ev.SetAttr(AttrOrgID, cid)
	ev.SetAttr(AttrOrgName, c.names[cid])
	return ev
}
