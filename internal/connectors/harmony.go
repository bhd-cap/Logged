package connectors

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"strconv"
	"strings"
	"time"

	"github.com/bhd-cap/logged/internal/schema"
)

func init() {
	Register(Spec{
		Type: "harmony_email", Name: "Check Point Harmony Email & Collaboration", Vendor: "Check Point", Category: "email", MultiTenant: true, OrgLabel: "Scope",
		Description: "Harmony Email & Collaboration (HEC) security events: phishing, malware, DLP, account anomalies. MSP keys see one scope per customer.",
		Fields: []Field{
			{Key: "gateway_url", Label: "Regional gateway", Default: "https://cloudinfra-gw-us.portal.checkpoint.com", Help: "US, EU (cloudinfra-gw.portal...), AU, IN, UK"},
			{Key: "auth_url", Label: "Auth URL", Default: "https://cloudinfra-gw.portal.checkpoint.com/auth/external"},
			{Key: "client_id", Label: "Client ID", Required: true},
			{Key: "access_key", Label: "Secret key", Secret: true, Required: true, Help: "Infinity Portal Account API key for the Email & Collaboration service (a User API key returns HTTP 500)"},
			{Key: "include_bulk", Label: "Include spam/graymail", Default: "false"},
		},
		DefaultSec: 300,
		New:        func() Puller { return &harmony{} },
	})
}

type harmony struct {
	token string
	exp   time.Time
}

func reqID() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	h := hex.EncodeToString(b)
	return h[:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:]
}

func (h *harmony) auth(ctx context.Context, rc *Run) error {
	if h.token != "" && time.Now().Before(h.exp) {
		return nil
	}
	var resp map[string]any
	body := map[string]string{"clientId": rc.Config("client_id", ""), "accessKey": rc.Secret("access_key")}
	if err := doJSON(ctx, rc.HTTP, "POST", rc.Config("auth_url", "https://cloudinfra-gw.portal.checkpoint.com/auth/external"), nil, body, &resp); err != nil {
		return err
	}
	h.token = str(resp, "data.token")
	if h.token == "" {
		return &HTTPError{0, "harmony auth: no token in response"}
	}
	exp, _ := strconv.Atoi(str(resp, "data.expiresIn"))
	h.exp = time.Now().Add(time.Duration(max(exp-60, 300)) * time.Second)
	return nil
}

// Pull reads one day per query: the event/query API caps a single query at
// 10,000 records and returns the same scrollId on every page.
func (h *harmony) Pull(ctx context.Context, rc *Run) error {
	if err := h.auth(ctx, rc); err != nil {
		return err
	}
	gw := strings.TrimRight(rc.Config("gateway_url", "https://cloudinfra-gw-us.portal.checkpoint.com"), "/")
	since := parseTime(rc.Checkpoint)
	if since.IsZero() {
		since = rc.Now().Add(-48 * time.Hour)
	}
	since = since.Add(-15 * time.Minute) // event state changes after creation; overlap and let dedup handle repeats
	includeBulk := rc.Config("include_bulk", "false") == "true"
	maxSeen := since
	for start := since; start.Before(rc.Now()); start = start.Add(24 * time.Hour) {
		end := start.Add(24 * time.Hour)
		if end.After(rc.Now()) {
			end = rc.Now()
		}
		scroll := ""
		got := 0
		for page := 0; page < 120; page++ {
			reqData := map[string]any{"startDate": start.Format(time.RFC3339), "endDate": end.Format(time.RFC3339)}
			if scroll != "" {
				reqData["scrollId"] = scroll
			}
			var resp map[string]any
			hdr := map[string]string{"Authorization": "Bearer " + h.token, "x-av-req-id": reqID()}
			if err := doJSON(ctx, rc.HTTP, "POST", gw+"/app/hec-api/v1.0/event/query", hdr, map[string]any{"requestData": reqData}, &resp); err != nil {
				return err
			}
			if code := str(resp, "responseEnvelope.responseCode"); code != "" && code != "200" {
				return &HTTPError{0, "harmony: " + code + " " + str(resp, "responseEnvelope.responseText")}
			}
			items := list(resp, "responseData")
			var evs []schema.Event
			for _, it := range items {
				m := obj(it)
				typ := strings.ToLower(str(m, "type"))
				if !includeBulk && (typ == "spam" || typ == "graymail" || typ == "bulk") {
					continue
				}
				ev := harmonyEvent(m)
				if ev.Timestamp.After(maxSeen) {
					maxSeen = ev.Timestamp
				}
				evs = append(evs, ev)
			}
			if err := rc.Emit(evs); err != nil {
				return err
			}
			got += len(items)
			total, _ := strconv.Atoi(str(resp, "responseEnvelope.recordsNumber"))
			scroll = str(resp, "responseEnvelope.scrollId")
			if len(items) == 0 || scroll == "" || (total > 0 && got >= total) {
				break
			}
		}
	}
	rc.Checkpoint = maxSeen.Format(time.RFC3339)
	return nil
}

func harmonyEvent(m map[string]any) schema.Event {
	typ := strings.ToLower(str(m, "type"))
	state := strings.ToLower(str(m, "state"))
	ev := schema.Event{
		ID: schema.NewID(), SourceType: "harmony_email", Vendor: "Check Point", Product: "Harmony Email & Collaboration (" + str(m, "saas") + ")",
		Timestamp: parseTime(str(m, "eventCreated")), Signature: harmonyTitle(typ, str(m, "senderAddress")), SignatureID: str(m, "eventId"),
		Message: firstNonEmpty(str(m, "description"), typ), Raw: rawJSON(m), Action: state,
	}
	ev.Severity = harmonySeverity(str(m, "severity"))
	switch typ {
	case "phishing", "malware", "suspicious_phishing", "suspicious_malware", "malicious_url", "malicious_url_click", "anomaly", "alert":
		ev.Category = schema.CatAlert
		if ev.Severity < schema.SevMedium {
			ev.Severity = schema.SevMedium
		}
	case "dlp":
		ev.Category = schema.CatEmail
		ev.Severity = max(ev.Severity, schema.SevMedium)
	default:
		ev.Category = schema.CatEmail
	}
	if state == "remediated" || state == "dismissed" || state == "exception" {
		ev.Severity = min(ev.Severity, schema.SevLow)
		ev.AddTag("remediated")
	}
	sender := str(m, "senderAddress")
	ev.SetAttr("sender", sender)
	if i := strings.LastIndex(sender, "@"); i > 0 {
		ev.SetAttr("sender_domain", strings.ToLower(sender[i+1:]))
	}
	for _, k := range []string{"recipient", "recipients", "owner", "user"} {
		if v := str(obj(m["additionalData"]), k); v != "" {
			ev.User = strings.Trim(strings.Split(v, ",")[0], `[]" `)
			break
		}
	}
	ev.SetAttr("event_type", typ)
	ev.SetAttr("state", state)
	ev.SetAttr("confidence", str(m, "confidenceIndicator"))
	ev.SetAttr("saas", str(m, "saas"))
	ev.SetAttr("entity_id", str(m, "entityId"))
	ev.SetAttr("portal_url", str(m, "entityLink"))
	ev.SetAttr("alert_id", str(m, "eventId"))
	scope := str(m, "customerId")
	if s := str(m, "scope"); s != "" {
		scope = s
	}
	ev.SetAttr(AttrOrgID, scope)
	ev.SetAttr(AttrOrgName, scope)
	return ev
}

func harmonySeverity(s string) uint8 {
	if n, err := strconv.Atoi(s); err == nil {
		switch {
		case n >= 5:
			return schema.SevCritical
		case n == 4:
			return schema.SevHigh
		case n == 3:
			return schema.SevMedium
		case n == 2:
			return schema.SevLow
		}
		return schema.SevInfo
	}
	return schema.ParseSeverity(s)
}

func harmonyTitle(typ, sender string) string {
	t := map[string]string{"phishing": "Phishing email", "suspicious_phishing": "Suspected phishing email", "malware": "Malware attachment",
		"suspicious_malware": "Suspected malware attachment", "malicious_url": "Malicious link in email", "malicious_url_click": "Malicious link clicked",
		"dlp": "Data loss prevention match", "anomaly": "Suspicious account activity", "shadow_it": "Shadow IT application"}[typ]
	if t == "" {
		t = "Email security event (" + typ + ")"
	}
	if sender != "" && typ != "anomaly" && typ != "shadow_it" {
		t += " from " + sender
	}
	return t
}
