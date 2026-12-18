// Package notify delivers alert/incident notices to Teams, Slack and signed
// generic webhooks (for SOAR, PSA/ITSM, XDR or OneVision automation).
package notify

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/bhd-cap/logged/internal/correlate"
	"github.com/bhd-cap/logged/internal/meta"
	"github.com/bhd-cap/logged/internal/schema"
)

// Dispatcher queues and sends notices.
type Dispatcher struct {
	Meta    *meta.Meta
	BaseURL string // dashboard URL for deep links
	HTTP    *http.Client
	queue   chan correlate.Notice
}

// New returns a dispatcher; call Run to start delivery.
func New(m *meta.Meta, baseURL string) *Dispatcher {
	return &Dispatcher{Meta: m, BaseURL: strings.TrimRight(baseURL, "/"), HTTP: &http.Client{Timeout: 10 * time.Second}, queue: make(chan correlate.Notice, 5000)}
}

// Enqueue never blocks; notices are dropped (and logged) when the queue is full.
func (d *Dispatcher) Enqueue(n correlate.Notice) {
	select {
	case d.queue <- n:
	default:
		slog.Warn("notify: queue full, notice dropped", "kind", n.Kind)
	}
}

// Run delivers until ctx is done.
func (d *Dispatcher) Run(ctx context.Context) {
	for {
		select {
		case n := <-d.queue:
			d.deliver(ctx, n)
		case <-ctx.Done():
			return
		}
	}
}

func (d *Dispatcher) deliver(ctx context.Context, n correlate.Notice) {
	tenant, sev := "", uint8(0)
	switch {
	case n.Incident != nil:
		tenant, sev = n.Incident.TenantID, n.Incident.Severity
	case n.Alert != nil:
		tenant, sev = n.Alert.TenantID, n.Alert.Severity
	default:
		return
	}
	chans, err := d.Meta.ListNotifications(ctx, meta.Scope{All: true})
	if err != nil {
		return
	}
	for i := range chans {
		c := &chans[i]
		if !c.Enabled || sev < c.MinSeverity || (c.TenantID != "" && c.TenantID != tenant) || !wants(c.Events, n.Kind) {
			continue
		}
		err := d.Send(ctx, c, n)
		c.LastSent = time.Now().UTC()
		c.LastError = ""
		if err != nil {
			c.LastError = err.Error()
			slog.Warn("notify: delivery failed", "channel", c.Name, "err", err)
		}
		_ = d.Meta.Docs.Put(ctx, meta.AllScope, meta.KNotifications, c.ID, c.TenantID, c)
	}
}

func wants(events []string, kind string) bool {
	if len(events) == 0 {
		return kind != correlate.EvAlertCreated // default: incidents only
	}
	for _, e := range events {
		if e == kind || e == "*" {
			return true
		}
	}
	return false
}

// Payload is the generic webhook body.
type Payload struct {
	Event     string         `json:"event"`
	Timestamp time.Time      `json:"timestamp"`
	TenantID  string         `json:"tenant_id"`
	Incident  *meta.Incident `json:"incident,omitempty"`
	Alert     *meta.Alert    `json:"alert,omitempty"`
	URL       string         `json:"url,omitempty"`
}

// Send delivers one notice to one channel (exported for the "test" button).
func (d *Dispatcher) Send(ctx context.Context, c *meta.Notification, n correlate.Notice) error {
	url, secret := d.Meta.NotificationSecrets(c)
	if url == "" {
		return fmt.Errorf("channel has no URL")
	}
	title, sev, tenant, link, facts := d.describe(n)
	var body []byte
	switch c.Type {
	case "teams":
		body = teamsCard(title, sev, tenant, link, facts)
	case "slack":
		body = slackMessage(title, sev, tenant, link, facts)
	default:
		p := Payload{Event: n.Kind, Timestamp: time.Now().UTC(), TenantID: tenant, Incident: n.Incident, Alert: n.Alert, URL: link}
		if p.Alert != nil && p.Alert.Sample != nil {
			a := *p.Alert
			a.Sample = nil
			p.Alert = &a
		}
		body, _ = json.Marshal(p)
	}
	var lastErr error
	for attempt := 0; attempt < 3; attempt++ {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
		if err != nil {
			return err
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("User-Agent", "Logged-Notifier/1.0")
		if secret != "" {
			ts := strconv.FormatInt(time.Now().Unix(), 10)
			mac := hmac.New(sha256.New, []byte(secret))
			mac.Write([]byte(ts + "."))
			mac.Write(body)
			req.Header.Set("X-Logged-Timestamp", ts)
			req.Header.Set("X-Logged-Signature", "sha256="+hex.EncodeToString(mac.Sum(nil)))
		}
		resp, err := d.HTTP.Do(req)
		if err == nil {
			io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
			resp.Body.Close()
			if resp.StatusCode < 300 {
				return nil
			}
			lastErr = fmt.Errorf("HTTP %d", resp.StatusCode)
			if resp.StatusCode < 500 && resp.StatusCode != 429 {
				return lastErr
			}
		} else {
			lastErr = err
		}
		time.Sleep(time.Duration(attempt+1) * time.Second)
	}
	return lastErr
}

func (d *Dispatcher) describe(n correlate.Notice) (title, sev, tenant, link string, facts [][2]string) {
	if in := n.Incident; in != nil {
		verb := "updated"
		if n.Kind == correlate.EvIncidentCreated {
			verb = "opened"
		}
		title = fmt.Sprintf("Incident #%d %s: %s", in.Number, verb, in.Title)
		sev, tenant = schema.SeverityName(in.Severity), in.TenantID
		link = d.BaseURL + "/t/" + in.TenantID + "/incidents/" + in.ID
		facts = [][2]string{{"Tenant", in.TenantID}, {"Severity", sev}, {"Score", strconv.Itoa(in.Score)},
			{"Alerts", strconv.Itoa(len(in.AlertIDs))}, {"Tactics", strings.Join(in.Tactics, ", ")}, {"Summary", in.Summary}}
		if n.Alert != nil && verb == "updated" {
			facts = append(facts, [2]string{"New alert", n.Alert.Title})
		}
		return
	}
	a := n.Alert
	title = "Alert: " + a.Title
	sev, tenant = schema.SeverityName(a.Severity), a.TenantID
	link = d.BaseURL + "/t/" + a.TenantID + "/alerts/" + a.ID
	facts = [][2]string{{"Tenant", a.TenantID}, {"Severity", sev}, {"Rule", a.RuleName}, {"Source", a.Source}}
	return
}

func teamsCard(title, sev, tenant, link string, facts [][2]string) []byte {
	var fs []map[string]string
	for _, f := range facts {
		if f[1] != "" {
			fs = append(fs, map[string]string{"title": f[0], "value": f[1]})
		}
	}
	color := map[string]string{"critical": "attention", "high": "attention", "medium": "warning"}[sev]
	if color == "" {
		color = "accent"
	}
	card := map[string]any{
		"type": "message",
		"attachments": []any{map[string]any{
			"contentType": "application/vnd.microsoft.card.adaptive",
			"content": map[string]any{
				"$schema": "http://adaptivecards.io/schemas/adaptive-card.json", "type": "AdaptiveCard", "version": "1.4",
				"body": []any{
					map[string]any{"type": "TextBlock", "text": title, "weight": "Bolder", "size": "Medium", "wrap": true, "color": color},
					map[string]any{"type": "FactSet", "facts": fs},
				},
				"actions": []any{map[string]any{"type": "Action.OpenUrl", "title": "Open in Logged", "url": link}},
			},
		}},
	}
	b, _ := json.Marshal(card)
	return b
}

func slackMessage(title, sev, tenant, link string, facts [][2]string) []byte {
	var lines []string
	for _, f := range facts {
		if f[1] != "" {
			lines = append(lines, "*"+f[0]+":* "+f[1])
		}
	}
	emoji := map[string]string{"critical": ":rotating_light:", "high": ":red_circle:", "medium": ":large_orange_circle:"}[sev]
	msg := map[string]any{
		"text": title,
		"blocks": []any{
			map[string]any{"type": "section", "text": map[string]string{"type": "mrkdwn", "text": emoji + " *<" + link + "|" + title + ">*"}},
			map[string]any{"type": "section", "text": map[string]string{"type": "mrkdwn", "text": strings.Join(lines, "\n")}},
		},
	}
	b, _ := json.Marshal(msg)
	return b
}
