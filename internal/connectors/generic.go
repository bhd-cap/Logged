package connectors

import (
	"context"
	"encoding/json"
	"net/url"
	"strings"
	"time"

	"github.com/bhd-cap/logged/internal/schema"
)

func init() {
	Register(Spec{
		Type: "generic_http", Name: "Generic REST API (pull)", Vendor: "Any", Category: "generic",
		Description: "Poll any JSON REST endpoint on a schedule (cloud platforms, XDR consoles, SaaS audit logs). Items are normalized with the generic JSON mapper.",
		Fields: []Field{
			{Key: "url", Label: "URL", Required: true, Help: "Use {since} for the last checkpoint (RFC3339), e.g. https://api.example.com/events?from={since}"},
			{Key: "items_path", Label: "Items path", Help: "Dotted path to the array in the response, e.g. data.items (blank = response is an array)"},
			{Key: "time_field", Label: "Timestamp field", Default: "timestamp"},
			{Key: "next_path", Label: "Next-page URL path", Help: "Dotted path to a next-page URL (optional)"},
			{Key: "source_type", Label: "Source type label", Default: "generic"},
			{Key: "auth_header", Label: "Auth header name", Default: "Authorization"},
			{Key: "auth_value", Label: "Auth header value", Secret: true, Help: "e.g. Bearer <token>"},
		},
		DefaultSec: 300,
		New:        func() Puller { return &genericHTTP{} },
	})
}

type genericHTTP struct{}

func (g *genericHTTP) Pull(ctx context.Context, rc *Run) error {
	since := parseTime(rc.Checkpoint)
	if since.IsZero() {
		since = rc.Now().Add(-24 * time.Hour)
	}
	u := strings.ReplaceAll(rc.Config("url", ""), "{since}", url.QueryEscape(since.Format(time.RFC3339)))
	hdr := map[string]string{}
	if v := rc.Secret("auth_value"); v != "" {
		hdr[rc.Config("auth_header", "Authorization")] = v
	}
	tf := rc.Config("time_field", "timestamp")
	maxSeen := since
	for page := 0; page < 50 && u != ""; page++ {
		var resp any
		if err := doJSON(ctx, rc.HTTP, "GET", u, hdr, nil, &resp); err != nil {
			return err
		}
		var items []any
		if p := rc.Config("items_path", ""); p != "" {
			items = list(obj(resp), p)
		} else if arr, ok := resp.([]any); ok {
			items = arr
		}
		var evs []schema.Event
		for _, it := range items {
			b, _ := json.Marshal(it)
			ev := rc.Parser.Parse(schema.RawEvent{ReceivedAt: rc.Now(), Format: "json", Raw: string(b), SourceType: rc.Config("source_type", "generic")})
			if t := parseTime(str(obj(it), tf)); t.After(maxSeen) {
				maxSeen = t
			}
			evs = append(evs, ev)
		}
		if err := rc.Emit(evs); err != nil {
			return err
		}
		u = ""
		if np := rc.Config("next_path", ""); np != "" {
			u = str(obj(resp), np)
		}
	}
	rc.Checkpoint = maxSeen.Format(time.RFC3339)
	return nil
}
