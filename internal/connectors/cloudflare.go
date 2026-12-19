package connectors

import (
	"context"
	"encoding/json"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/bhd-cap/logged/internal/schema"
)

func init() {
	Register(Spec{
		Type: "cloudflare", Name: "Cloudflare", Vendor: "Cloudflare", Category: "cloud", MultiTenant: true, OrgLabel: "Account",
		Description: "Account audit logs (configuration changes, API token use) and Zero Trust Access sign-in requests. One API token can read several client accounts; map each account to a client. For WAF and DNS logs, use Logpush to Logged's HTTP ingest.",
		Fields: []Field{
			{Key: "api_token", Label: "API token", Secret: true, Required: true},
			{Key: "account_ids", Label: "Account IDs", Help: "Comma separated. Blank reads every account the token can see"},
			{Key: "collect", Label: "Collect", Default: "audit,access", Help: "Comma list: audit, access"},
			{Key: "base_url", Label: "API URL", Default: "https://api.cloudflare.com/client/v4"},
		},
		Permissions: []string{"Account › Account Settings: Read (audit logs)", "Account › Access: Audit Logs: Read"}, DefaultSec: 300,
		New: func() Puller { return &cloudflare{} },
	})
}

type cloudflare struct{}

type cfCheckpoint map[string]time.Time // "audit:<account>" / "access:<account>" -> last seen

func (c *cloudflare) Pull(ctx context.Context, rc *Run) error {
	base := strings.TrimRight(rc.Config("base_url", "https://api.cloudflare.com/client/v4"), "/")
	hdr := map[string]string{"Authorization": "Bearer " + rc.Secret("api_token")}
	cp := cfCheckpoint{}
	_ = json.Unmarshal([]byte(rc.Checkpoint), &cp)
	names := map[string]string{}
	var accounts []string
	for _, a := range strings.Split(rc.Config("account_ids", ""), ",") {
		if a = strings.TrimSpace(a); a != "" {
			accounts = append(accounts, a)
		}
	}
	// account names (and the account list when none were given)
	for page := 1; page <= 20; page++ {
		var resp map[string]any
		if err := doJSON(ctx, rc.HTTP, "GET", base+"/accounts?per_page=50&page="+strconv.Itoa(page), hdr, nil, &resp); err != nil {
			if len(accounts) > 0 {
				break // a token scoped to named accounts may not list them
			}
			return err
		}
		res := list(resp, "result")
		for _, a := range res {
			names[str(obj(a), "id")] = str(obj(a), "name")
		}
		if len(res) < 50 {
			break
		}
	}
	if len(accounts) == 0 {
		for id := range names {
			accounts = append(accounts, id)
		}
	}
	collect := rc.Config("collect", "audit,access")
	var firstErr error
	for _, acct := range accounts {
		if strings.Contains(collect, "audit") {
			if err := c.audit(ctx, rc, base, hdr, acct, names[acct], cp); err != nil && firstErr == nil {
				firstErr = err
			}
		}
		if strings.Contains(collect, "access") {
			if err := c.access(ctx, rc, base, hdr, acct, names[acct], cp); err != nil && firstErr == nil {
				firstErr = err
			}
		}
	}
	b, _ := json.Marshal(cp)
	rc.Checkpoint = string(b)
	return firstErr
}

func (c *cloudflare) since(rc *Run, cp cfCheckpoint, key string) time.Time {
	if t := cp[key]; !t.IsZero() {
		return t
	}
	return rc.Now().Add(-24 * time.Hour)
}

func (c *cloudflare) audit(ctx context.Context, rc *Run, base string, hdr map[string]string, acct, name string, cp cfCheckpoint) error {
	key := "audit:" + acct
	since := c.since(rc, cp, key)
	last := since
	for page := 1; page <= 20; page++ {
		q := url.Values{"since": {since.Add(time.Millisecond).Format(time.RFC3339Nano)}, "direction": {"asc"}, "per_page": {"1000"}, "page": {strconv.Itoa(page)}}
		var resp map[string]any
		if err := doJSON(ctx, rc.HTTP, "GET", base+"/accounts/"+url.PathEscape(acct)+"/audit_logs?"+q.Encode(), hdr, nil, &resp); err != nil {
			return err
		}
		res := list(resp, "result")
		var evs []schema.Event
		for _, r := range res {
			m := obj(r)
			ev := cfAudit(m)
			if ev.Timestamp.After(last) {
				last = ev.Timestamp
			}
			ev.SetAttr(AttrOrgID, acct)
			ev.SetAttr(AttrOrgName, name)
			evs = append(evs, ev)
		}
		if err := rc.Emit(evs); err != nil {
			return err
		}
		if len(res) < 1000 {
			break
		}
	}
	cp[key] = last
	return nil
}

func cfAudit(m map[string]any) schema.Event {
	act := str(m, "action.type")
	ok := str(m, "action.result") != "false"
	ev := schema.Event{
		ID: schema.NewID(), SourceType: "cloudflare", Vendor: "Cloudflare", Product: "Cloudflare", Category: schema.CatAudit, Action: act,
		Timestamp: parseTime(str(m, "when")), User: firstNonEmpty(str(m, "actor.email"), str(m, "actor.id")), SrcIP: str(m, "actor.ip"),
		Raw: rawJSON(m),
	}
	ev.Outcome = map[bool]string{true: schema.OutcomeSuccess, false: schema.OutcomeFailure}[ok]
	res := strings.TrimSpace(str(m, "resource.type") + " " + str(m, "resource.id"))
	ev.Message = "Cloudflare " + act + " " + res + " by " + firstNonEmpty(ev.User, "unknown")
	if info := str(m, "action.info"); info != "" {
		ev.Message += ": " + info
	}
	ev.SetAttr("resource_type", str(m, "resource.type"))
	ev.SetAttr("resource_id", str(m, "resource.id"))
	ev.SetAttr("actor_type", str(m, "actor.type"))
	ev.SetAttr("interface", str(m, "interface"))
	ev.SetAttr("zone", str(m, "metadata.zone_name"))
	// changes that weaken protection or grant access deserve a look
	switch lact := strings.ToLower(act + " " + res); {
	case strings.Contains(lact, "token") && (strings.Contains(lact, "create") || strings.Contains(lact, "roll")),
		strings.Contains(lact, "member") && (strings.Contains(lact, "add") || strings.Contains(lact, "create")),
		strings.Contains(lact, "firewall") && strings.Contains(lact, "delete"),
		strings.Contains(lact, "waf") && (strings.Contains(lact, "delete") || strings.Contains(lact, "disable")):
		ev.Severity = schema.SevMedium
	default:
		ev.Severity = schema.SevInfo
	}
	return ev
}

func (c *cloudflare) access(ctx context.Context, rc *Run, base string, hdr map[string]string, acct, name string, cp cfCheckpoint) error {
	key := "access:" + acct
	since := c.since(rc, cp, key)
	last := since
	q := url.Values{"since": {since.Add(time.Millisecond).Format(time.RFC3339Nano)}, "direction": {"asc"}, "limit": {"1000"}}
	var resp map[string]any
	if err := doJSON(ctx, rc.HTTP, "GET", base+"/accounts/"+url.PathEscape(acct)+"/access/logs/access_requests?"+q.Encode(), hdr, nil, &resp); err != nil {
		if he, ok := err.(*HTTPError); ok && (he.Status == 403 || he.Status == 404) {
			return nil // account without Zero Trust, or token without Access read
		}
		return err
	}
	var evs []schema.Event
	for _, r := range list(resp, "result") {
		m := obj(r)
		allowed := str(m, "allowed") == "true"
		ev := schema.Event{
			ID: schema.NewID(), SourceType: "cloudflare", Vendor: "Cloudflare", Product: "Zero Trust Access", Category: schema.CatAuthentication, Action: "login",
			Timestamp: parseTime(str(m, "created_at")), User: str(m, "user_email"), SrcIP: str(m, "ip_address"),
			Application: firstNonEmpty(str(m, "app_domain"), str(m, "app_uid")), SrcCountry: strings.ToUpper(str(m, "country")), Raw: rawJSON(m),
		}
		if allowed {
			ev.Outcome = schema.OutcomeSuccess
		} else {
			ev.Outcome, ev.Severity = schema.OutcomeFailure, schema.SevLow
		}
		ev.Message = "Access " + map[bool]string{true: "allowed", false: "blocked"}[allowed] + " for " + ev.User + " to " + ev.Application
		ev.SetAttr("access_action", str(m, "action"))
		ev.SetAttr("connection", str(m, "connection"))
		ev.SetAttr("ray_id", str(m, "ray_id"))
		ev.SetAttr(AttrOrgID, acct)
		ev.SetAttr(AttrOrgName, name)
		if ev.Timestamp.After(last) {
			last = ev.Timestamp
		}
		evs = append(evs, ev)
	}
	if err := rc.Emit(evs); err != nil {
		return err
	}
	cp[key] = last
	return nil
}
