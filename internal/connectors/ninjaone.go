package connectors

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/bhd-cap/logged/internal/schema"
)

func init() {
	Register(Spec{
		Type: "ninjaone", Name: "NinjaOne", Vendor: "NinjaOne", Category: "rmm", MultiTenant: true, OrgLabel: "Organization",
		Description: "NinjaOne activity feed: AV/EDR threats, triggered conditions, patching, remote access and admin actions. Organizations map to tenants.",
		Fields: []Field{
			{Key: "base_url", Label: "Instance URL", Default: "https://app.ninjarmm.com", Help: "app / us2 / eu / ca / oc .ninjarmm.com"},
			{Key: "client_id", Label: "Client ID", Required: true},
			{Key: "client_secret", Label: "Client secret", Secret: true, Required: true},
		},
		Permissions: []string{"API scope: monitoring (client credentials)"}, DefaultSec: 300,
		New: func() Puller { return &ninja{} },
	})
}

type ninja struct {
	token     string
	exp       time.Time
	devices   map[string]ninjaDevice
	orgs      map[string]string
	devLoaded time.Time
}

type ninjaDevice struct {
	name, org, class string
}

func (n *ninja) auth(ctx context.Context, rc *Run, base string) error {
	if n.token != "" && time.Now().Before(n.exp) {
		return nil
	}
	form := url.Values{"grant_type": {"client_credentials"}, "client_id": {rc.Config("client_id", "")}, "client_secret": {rc.Secret("client_secret")}, "scope": {"monitoring"}}
	req, _ := http.NewRequestWithContext(ctx, "POST", base+"/ws/oauth/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := rc.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	var tok struct {
		AccessToken string `json:"access_token"`
		ExpiresIn   int    `json:"expires_in"`
	}
	if resp.StatusCode != 200 {
		return &HTTPError{resp.StatusCode, "ninjaone oauth failed"}
	}
	if err := json.NewDecoder(resp.Body).Decode(&tok); err != nil {
		return err
	}
	n.token = tok.AccessToken
	n.exp = time.Now().Add(time.Duration(max(tok.ExpiresIn-60, 60)) * time.Second)
	return nil
}

func (n *ninja) loadInventory(ctx context.Context, rc *Run, base string, hdr map[string]string) error {
	if n.devices != nil && time.Since(n.devLoaded) < time.Hour {
		return nil
	}
	n.devices, n.orgs = map[string]ninjaDevice{}, map[string]string{}
	var orgs []map[string]any
	if err := doJSON(ctx, rc.HTTP, "GET", base+"/v2/organizations?pageSize=1000", hdr, nil, &orgs); err != nil {
		return err
	}
	for _, o := range orgs {
		n.orgs[str(o, "id")] = str(o, "name")
	}
	after := ""
	for page := 0; page < 200; page++ {
		u := base + "/v2/devices?pageSize=1000"
		if after != "" {
			u += "&after=" + after
		}
		var devs []map[string]any
		if err := doJSON(ctx, rc.HTTP, "GET", u, hdr, nil, &devs); err != nil {
			return err
		}
		for _, d := range devs {
			id := str(d, "id")
			n.devices[id] = ninjaDevice{name: firstNonEmpty(str(d, "systemName"), str(d, "dnsName"), str(d, "displayName")), org: str(d, "organizationId"), class: str(d, "nodeClass")}
			after = id
		}
		if len(devs) < 1000 {
			break
		}
	}
	n.devLoaded = time.Now()
	return nil
}

func (n *ninja) Pull(ctx context.Context, rc *Run) error {
	base := strings.TrimRight(rc.Config("base_url", "https://app.ninjarmm.com"), "/")
	if err := n.auth(ctx, rc, base); err != nil {
		return err
	}
	hdr := map[string]string{"Authorization": "Bearer " + n.token}
	if err := n.loadInventory(ctx, rc, base, hdr); err != nil {
		return err
	}
	last, _ := strconv.ParseInt(rc.Checkpoint, 10, 64)
	// The API may return pages newest-first or oldest-first; walking with
	// olderThan=<min id of page> while keeping newerThan=<checkpoint> covers both.
	maxID, older := last, int64(0)
	for page := 0; page < 50; page++ {
		u := base + "/v2/activities?pageSize=1000"
		if last > 0 {
			u += "&newerThan=" + strconv.FormatInt(last, 10)
		} else {
			u += "&after=" + url.QueryEscape(rc.Now().Add(-24*time.Hour).Format("20060102"))
		}
		if older > 0 {
			u += "&olderThan=" + strconv.FormatInt(older, 10)
		}
		var resp map[string]any
		if err := doJSON(ctx, rc.HTTP, "GET", u, hdr, nil, &resp); err != nil {
			return err
		}
		acts := list(resp, "activities")
		var evs []schema.Event
		minID := int64(0)
		for _, a := range acts {
			m := obj(a)
			id, _ := strconv.ParseInt(str(m, "id"), 10, 64)
			if id <= last {
				continue
			}
			maxID = max(maxID, id)
			if minID == 0 || id < minID {
				minID = id
			}
			evs = append(evs, n.event(m))
		}
		if err := rc.Emit(evs); err != nil {
			return err
		}
		if len(acts) < 1000 || minID == 0 || minID == older {
			break
		}
		older = minID
	}
	last = maxID
	if last > 0 {
		rc.Checkpoint = strconv.FormatInt(last, 10)
	}
	return nil
}

func (n *ninja) event(a map[string]any) schema.Event {
	ts := time.Now().UTC()
	if f, err := strconv.ParseFloat(str(a, "activityTime"), 64); err == nil && f > 0 {
		ts = time.Unix(int64(f), int64((f-float64(int64(f)))*1e9)).UTC()
	}
	dev := n.devices[str(a, "deviceId")]
	typ := strings.ToUpper(str(a, "activityType"))
	status := strings.ToUpper(firstNonEmpty(str(a, "statusCode"), str(a, "status")))
	ev := schema.Event{
		ID: schema.NewID(), SourceType: "ninjaone", Vendor: "NinjaOne", Product: "NinjaOne RMM", Timestamp: ts,
		Host: dev.name, Message: firstNonEmpty(str(a, "message"), str(a, "subject"), typ+" "+status), Signature: str(a, "subject"),
		SignatureID: str(a, "id"), Raw: rawJSON(a),
	}
	switch strings.ToUpper(str(a, "severity")) {
	case "CRITICAL":
		ev.Severity = schema.SevCritical
	case "MAJOR":
		ev.Severity = schema.SevHigh
	case "MODERATE":
		ev.Severity = schema.SevMedium
	case "MINOR":
		ev.Severity = schema.SevLow
	default:
		ev.Severity = schema.SevInfo
	}
	switch {
	case typ == "ANTIVIRUS" || typ == "SECURITY" || strings.Contains(status, "THREAT"):
		ev.Category = schema.CatAlert
		ev.Action = "alert"
		ev.Signature = firstNonEmpty(ev.Signature, "Endpoint threat ("+status+")")
		if ev.Severity < schema.SevMedium {
			ev.Severity = schema.SevMedium
		}
		if strings.Contains(status, "QUARANTINED") || strings.Contains(status, "REMOVED") || strings.Contains(status, "CLEANED") {
			ev.SetAttr("mitigation_status", "mitigated")
		}
	case typ == "CONDITION" || typ == "MONITOR":
		ev.Category = schema.CatMonitoring
		ev.Action = strings.ToLower(status)
	case typ == "REMOTE_TOOLS" || typ == "TEAMVIEWER" || typ == "RDP" || typ == "SPLASHTOP":
		ev.Category = schema.CatAudit
		ev.Action = "remote_session"
	case typ == "SYSTEM" && strings.Contains(status, "LOGIN"):
		ev.Category = schema.CatAuthentication
		ev.Action = "login"
		if strings.Contains(status, "FAIL") {
			ev.Outcome = schema.OutcomeFailure
		} else {
			ev.Outcome = schema.OutcomeSuccess
		}
	case strings.Contains(typ, "PATCH"):
		ev.Category = schema.CatSystem
		ev.Action = "patch"
	case typ == "SCRIPTING" || typ == "ACTIONSET":
		ev.Category = schema.CatAudit
		ev.Action = "script"
	default:
		ev.Category = schema.CatSystem
		ev.Action = strings.ToLower(typ)
	}
	if u := str(a, "user"); u != "" {
		ev.User = u
	}
	ev.SetAttr("activity_type", typ)
	ev.SetAttr("status_code", status)
	ev.SetAttr("device_id", str(a, "deviceId"))
	ev.SetAttr("node_class", dev.class)
	ev.SetAttr("alert_id", str(a, "id"))
	ev.SetAttr(AttrOrgID, dev.org)
	ev.SetAttr(AttrOrgName, firstNonEmpty(n.orgs[dev.org], fmt.Sprint("org ", dev.org)))
	return ev
}
