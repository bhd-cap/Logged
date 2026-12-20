package connectors

import (
	"context"
	"encoding/json"
	"strconv"
	"strings"
	"time"

	"github.com/bhd-cap/logged/internal/schema"
)

func init() {
	Register(Spec{
		Type: "zabbix", Name: "Zabbix", Vendor: "Zabbix", Category: "monitoring", MultiTenant: true, OrgLabel: "Tag value / host group",
		Description: "Zabbix problem and recovery events (event.get). Route clients by a host tag (e.g. client=acme) or by host group name.",
		Fields: []Field{
			{Key: "url", Label: "API URL", Required: true, Help: "https://zabbix.example.com/api_jsonrpc.php"},
			{Key: "api_token", Label: "API token", Secret: true, Required: true, Help: "Zabbix 5.4+ API token (read-only user)"},
			{Key: "tenant_tag", Label: "Tenant tag name", Default: "client", Help: "Event/host tag whose value maps to a tenant; host groups are used when absent"},
			{Key: "min_severity", Label: "Minimum Zabbix severity (0-5)", Default: "2"},
		},
		DefaultSec: 120,
		New:        func() Puller { return &zabbix{} },
	})
}

type zabbix struct {
	id     int
	groups map[string][]string // hostid -> group names
	loaded time.Time
}

func (z *zabbix) call(ctx context.Context, rc *Run, method string, params any, out any) error {
	z.id++
	body := map[string]any{"jsonrpc": "2.0", "method": method, "params": params, "id": z.id}
	var resp struct {
		Result json.RawMessage `json:"result"`
		Error  *struct {
			Code    int    `json:"code"`
			Message string `json:"message"`
			Data    string `json:"data"`
		} `json:"error"`
	}
	hdr := map[string]string{"Authorization": "Bearer " + rc.Secret("api_token")}
	if err := doJSON(ctx, rc.HTTP, "POST", rc.Config("url", ""), hdr, body, &resp); err != nil {
		return err
	}
	if resp.Error != nil {
		return &HTTPError{resp.Error.Code, resp.Error.Message + " " + resp.Error.Data}
	}
	return json.Unmarshal(resp.Result, out)
}

func (z *zabbix) loadGroups(ctx context.Context, rc *Run) error {
	if z.groups != nil && time.Since(z.loaded) < time.Hour {
		return nil
	}
	var hosts []map[string]any
	// selectHostGroups (6.2+) with fallback to selectGroups (older).
	if err := z.call(ctx, rc, "host.get", map[string]any{"output": []string{"hostid"}, "selectHostGroups": []string{"name"}}, &hosts); err != nil {
		if err2 := z.call(ctx, rc, "host.get", map[string]any{"output": []string{"hostid"}, "selectGroups": []string{"name"}}, &hosts); err2 != nil {
			return err
		}
	}
	z.groups = map[string][]string{}
	for _, h := range hosts {
		id := str(h, "hostid")
		for _, key := range []string{"hostgroups", "groups"} {
			for _, g := range list(h, key) {
				z.groups[id] = append(z.groups[id], str(obj(g), "name"))
			}
		}
	}
	z.loaded = time.Now()
	return nil
}

func (z *zabbix) Pull(ctx context.Context, rc *Run) error {
	if err := z.loadGroups(ctx, rc); err != nil {
		return err
	}
	// Checkpoint is the last event id (monotonic in Zabbix); the first run looks back 24h.
	lastID, _ := strconv.ParseInt(rc.Checkpoint, 10, 64)
	minSev, _ := strconv.Atoi(rc.Config("min_severity", "2"))
	var sevs []int
	for s := minSev; s <= 5; s++ {
		sevs = append(sevs, s)
	}
	tag := rc.Config("tenant_tag", "client")
	for page := 0; page < 20; page++ {
		var events []map[string]any
		params := map[string]any{
			"output": "extend", "source": 0, "object": 0, "sortfield": []string{"eventid"}, "sortorder": "ASC",
			"selectHosts": []string{"hostid", "host", "name"}, "selectTags": "extend", "limit": 1000, "severities": sevs,
		}
		if lastID > 0 {
			params["eventid_from"] = strconv.FormatInt(lastID+1, 10)
		} else {
			params["time_from"] = rc.Now().Add(-24 * time.Hour).Unix()
		}
		if err := z.call(ctx, rc, "event.get", params, &events); err != nil {
			return err
		}
		var evs []schema.Event
		for _, e := range events {
			if id, _ := strconv.ParseInt(str(e, "eventid"), 10, 64); id > lastID {
				lastID = id
			}
			evs = append(evs, z.event(e, tag))
		}
		if err := rc.Emit(evs); err != nil {
			return err
		}
		if len(events) < 1000 {
			break
		}
	}
	if lastID > 0 {
		rc.Checkpoint = strconv.FormatInt(lastID, 10)
	}
	return nil
}

func (z *zabbix) event(e map[string]any, tenantTag string) schema.Event {
	clock, _ := strconv.ParseInt(str(e, "clock"), 10, 64)
	sev, _ := strconv.Atoi(str(e, "severity"))
	ev := schema.Event{
		ID: schema.NewID(), SourceType: "zabbix", Vendor: "Zabbix", Product: "Zabbix", Category: schema.CatMonitoring,
		Timestamp: time.Unix(clock, 0).UTC(), Signature: str(e, "name"), SignatureID: str(e, "eventid"), Message: str(e, "name"),
		Severity: []uint8{1, 1, 2, 3, 4, 5}[max(0, min(sev, 5))], Raw: rawJSON(e),
	}
	if str(e, "value") == "0" {
		ev.Action = "recovery"
		ev.Outcome = schema.OutcomeSuccess
		ev.Severity = schema.SevInfo
	} else {
		ev.Action = "problem"
		ev.Outcome = schema.OutcomeFailure
	}
	var hostID string
	if hs := list(e, "hosts"); len(hs) > 0 {
		h := obj(hs[0])
		ev.Host, hostID = str(h, "host"), str(h, "hostid")
		ev.SetAttr("host_name", str(h, "name"))
	}
	org := ""
	var tags []string
	for _, t := range list(e, "tags") {
		tm := obj(t)
		tags = append(tags, str(tm, "tag")+"="+str(tm, "value"))
		if strings.EqualFold(str(tm, "tag"), tenantTag) {
			org = str(tm, "value")
		}
	}
	if org == "" {
		if gs := z.groups[hostID]; len(gs) > 0 {
			org = gs[0]
			for _, g := range gs { // prefer the top-level client group "Acme/Servers" -> "Acme"
				if i := strings.IndexByte(g, '/'); i > 0 {
					org = g[:i]
					break
				}
			}
		}
	}
	ev.SetAttr("zabbix_tags", strings.Join(tags, ","))
	ev.SetAttr("acknowledged", str(e, "acknowledged"))
	ev.SetAttr("r_eventid", str(e, "r_eventid"))
	ev.SetAttr(AttrOrgID, org)
	ev.SetAttr(AttrOrgName, org)
	return ev
}
