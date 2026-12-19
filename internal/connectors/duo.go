package connectors

import (
	"context"
	"crypto/hmac"
	"crypto/sha1"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/bhd-cap/logged/internal/schema"
)

func init() {
	Register(Spec{
		Type: "duo", Name: "Cisco Duo", Vendor: "Cisco", Category: "identity", MultiTenant: true, OrgLabel: "Duo account",
		Description: "Duo authentication logs (push, passcode and phone approvals, denials and fraud reports) and administrator actions from the Admin API. With an MSP parent's Accounts API credentials, list child account IDs to read every client.",
		Fields: []Field{
			{Key: "api_host", Label: "API hostname", Required: true, Help: "api-XXXXXXXX.duosecurity.com"},
			{Key: "integration_key", Label: "Integration key", Required: true},
			{Key: "secret_key", Label: "Secret key", Secret: true, Required: true},
			{Key: "account_ids", Label: "Child account IDs", Help: "MSP parent only: comma separated Duo account IDs to read"},
		},
		Permissions: []string{"Admin API: Grant read log"}, DefaultSec: 300,
		New: func() Puller { return &duo{} },
	})
}

type duo struct{}

// duoSign signs an Admin API request (Duo's HMAC-SHA1 canonical request).
func duoSign(ikey, skey, method, host, path string, params url.Values, date string) string {
	keys := make([]string, 0, len(params))
	for k := range params {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var qs []string
	for _, k := range keys {
		for _, v := range params[k] {
			qs = append(qs, duoEscape(k)+"="+duoEscape(v))
		}
	}
	canon := strings.Join([]string{date, strings.ToUpper(method), strings.ToLower(host), path, strings.Join(qs, "&")}, "\n")
	mac := hmac.New(sha1.New, []byte(skey))
	mac.Write([]byte(canon))
	return "Basic " + base64.StdEncoding.EncodeToString([]byte(ikey+":"+hex.EncodeToString(mac.Sum(nil))))
}

// duoEscape is RFC 3986 escaping (spaces as %20, "~" kept).
func duoEscape(s string) string {
	return strings.ReplaceAll(url.QueryEscape(s), "+", "%20")
}

func (d *duo) get(ctx context.Context, rc *Run, path string, params url.Values, out any) error {
	host := strings.TrimPrefix(strings.TrimRight(rc.Config("api_host", ""), "/"), "https://")
	scheme := "https://"
	if strings.HasPrefix(host, "http://") { // tests
		scheme, host = "http://", strings.TrimPrefix(host, "http://")
	}
	date := time.Now().UTC().Format("Mon, 02 Jan 2006 15:04:05 -0000")
	hdr := map[string]string{"Date": date, "Authorization": duoSign(rc.Config("integration_key", ""), rc.Secret("secret_key"), "GET", host, path, params, date)}
	qs := ""
	if len(params) > 0 {
		qs = "?" + strings.ReplaceAll(params.Encode(), "+", "%20")
	}
	return doJSON(ctx, rc.HTTP, "GET", scheme+host+path+qs, hdr, nil, out)
}

type duoCheckpoint map[string]int64 // "auth:<account>" (ms) / "admin:<account>" (s)

func (d *duo) Pull(ctx context.Context, rc *Run) error {
	cp := duoCheckpoint{}
	_ = json.Unmarshal([]byte(rc.Checkpoint), &cp)
	accounts := []string{""}
	if ids := strings.TrimSpace(rc.Config("account_ids", "")); ids != "" {
		accounts = nil
		for _, a := range strings.Split(ids, ",") {
			if a = strings.TrimSpace(a); a != "" {
				accounts = append(accounts, a)
			}
		}
	}
	var firstErr error
	for _, acct := range accounts {
		if err := d.authLogs(ctx, rc, acct, cp); err != nil && firstErr == nil {
			firstErr = err
		}
		if err := d.adminLogs(ctx, rc, acct, cp); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	b, _ := json.Marshal(cp)
	rc.Checkpoint = string(b)
	return firstErr
}

func (d *duo) org(ev *schema.Event, rc *Run, acct string) {
	if acct == "" {
		acct = "duo:" + rc.Config("api_host", "") // single account: one org for routing
	}
	ev.SetAttr(AttrOrgID, acct)
}

func (d *duo) authLogs(ctx context.Context, rc *Run, acct string, cp duoCheckpoint) error {
	key := "auth:" + acct
	minT := cp[key]
	if minT == 0 {
		minT = rc.Now().Add(-24 * time.Hour).UnixMilli()
	}
	maxT := rc.Now().Add(-2 * time.Minute).UnixMilli() // Duo needs logs to settle
	if maxT <= minT {
		return nil
	}
	params := url.Values{"mintime": {strconv.FormatInt(minT+1, 10)}, "maxtime": {strconv.FormatInt(maxT, 10)}, "limit": {"1000"}, "sort": {"ts:asc"}}
	if acct != "" {
		params.Set("account_id", acct)
	}
	last := minT
	for page := 0; page < 20; page++ {
		var resp map[string]any
		if err := d.get(ctx, rc, "/admin/v2/logs/authentication", params, &resp); err != nil {
			return err
		}
		var evs []schema.Event
		for _, l := range list(resp, "response.authlogs") {
			m := obj(l)
			ev := duoAuth(m)
			d.org(&ev, rc, acct)
			if ms := ev.Timestamp.UnixMilli(); ms > last {
				last = ms
			}
			evs = append(evs, ev)
		}
		if err := rc.Emit(evs); err != nil {
			return err
		}
		next := list(resp, "response.metadata.next_offset")
		if len(next) == 0 {
			break
		}
		var parts []string
		for _, p := range next {
			parts = append(parts, str(map[string]any{"v": p}, "v"))
		}
		params.Set("next_offset", strings.Join(parts, ","))
	}
	cp[key] = last
	return nil
}

func duoAuth(m map[string]any) schema.Event {
	result := strings.ToLower(str(m, "result"))
	ts := parseTime(str(m, "isotimestamp"))
	if ts.IsZero() {
		if sec, err := strconv.ParseInt(str(m, "timestamp"), 10, 64); err == nil {
			ts = time.Unix(sec, 0).UTC()
		}
	}
	ev := schema.Event{
		ID: schema.NewID(), SourceType: "duo", Vendor: "Cisco", Product: "Duo", Category: schema.CatAuthentication, Action: "mfa",
		Timestamp: ts, User: firstNonEmpty(str(m, "email"), str(m, "user.name")), SrcIP: str(m, "access_device.ip"),
		Application: str(m, "application.name"), SrcCountry: str(m, "access_device.location.country"), Host: str(m, "access_device.hostname"),
		Raw: rawJSON(m),
	}
	reason := str(m, "reason")
	switch result {
	case "success":
		ev.Outcome = schema.OutcomeSuccess
	case "fraud":
		ev.Outcome, ev.Severity = schema.OutcomeFailure, schema.SevHigh
		ev.AddTag("mfa_fraud") // the user said "this wasn't me"
	default:
		ev.Outcome, ev.Severity = schema.OutcomeFailure, schema.SevLow
	}
	if reason == "user_marked_fraud" {
		ev.Severity = schema.SevHigh
		ev.AddTag("mfa_fraud")
	}
	if str(m, "event_type") == "enrollment" {
		ev.Action = "mfa_enroll"
	}
	ev.Message = "Duo " + firstNonEmpty(str(m, "factor"), "authentication") + " " + firstNonEmpty(result, "unknown") + " for " + ev.User + " to " + ev.Application
	if reason != "" {
		ev.Message += " (" + strings.ReplaceAll(reason, "_", " ") + ")"
	}
	ev.SetAttr("factor", str(m, "factor"))
	ev.SetAttr("reason", reason)
	ev.SetAttr("txid", str(m, "txid"))
	ev.SetAttr("auth_device", str(m, "auth_device.name"))
	ev.SetAttr("auth_device_ip", str(m, "auth_device.ip"))
	ev.SetAttr("geo_city", str(m, "access_device.location.city"))
	ev.SetAttr("os", str(m, "access_device.os"))
	ev.SetAttr("browser", str(m, "access_device.browser"))
	return ev
}

func (d *duo) adminLogs(ctx context.Context, rc *Run, acct string, cp duoCheckpoint) error {
	key := "admin:" + acct
	minT := cp[key]
	if minT == 0 {
		minT = rc.Now().Add(-24 * time.Hour).Unix()
	}
	params := url.Values{"mintime": {strconv.FormatInt(minT+1, 10)}}
	if acct != "" {
		params.Set("account_id", acct)
	}
	var resp map[string]any
	if err := d.get(ctx, rc, "/admin/v1/logs/administrator", params, &resp); err != nil {
		return err
	}
	last := minT
	var evs []schema.Event
	for _, l := range list(resp, "response") {
		m := obj(l)
		sec, _ := strconv.ParseInt(str(m, "timestamp"), 10, 64)
		act := str(m, "action")
		ev := schema.Event{
			ID: schema.NewID(), SourceType: "duo", Vendor: "Cisco", Product: "Duo", Category: schema.CatAudit, Action: act,
			Timestamp: time.Unix(sec, 0).UTC(), User: str(m, "username"), Outcome: schema.OutcomeSuccess, Severity: schema.SevInfo, Raw: rawJSON(m),
		}
		ev.Message = "Duo admin " + strings.ReplaceAll(act, "_", " ") + " " + str(m, "object") + " by " + ev.User
		ev.SetAttr("object", str(m, "object"))
		// weakening MFA (bypass codes, policy changes, removing devices) deserves a look
		if strings.Contains(act, "bypass") || strings.Contains(act, "policy") || strings.HasSuffix(act, "_delete") || strings.Contains(act, "admin_create") {
			ev.Severity = schema.SevMedium
		}
		d.org(&ev, rc, acct)
		if sec > last {
			last = sec
		}
		evs = append(evs, ev)
	}
	if err := rc.Emit(evs); err != nil {
		return err
	}
	cp[key] = last
	return nil
}
