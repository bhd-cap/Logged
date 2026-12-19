package server

import (
	"context"
	_ "embed"
	"net"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/bhd-cap/logged/internal/correlate"
	"github.com/bhd-cap/logged/internal/meta"
	"github.com/bhd-cap/logged/internal/query"
	"github.com/bhd-cap/logged/internal/schema"
	"github.com/bhd-cap/logged/internal/store"
)

// ---------------------------------------------------------------------------
// threat intel

// GET /intel?q=&limit= — newest first; counts cover everything in reach.
func (s *Server) listIntel(w http.ResponseWriter, r *http.Request, rc *reqCtx) error {
	inds, err := s.Meta.ListIndicators(r.Context(), rc.MS, 0)
	if err != nil {
		return err
	}
	limit := intParam(r, "limit", 500, 10000)
	q := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("q")))
	bySource := map[string]int{}
	out := make([]meta.Indicator, 0, min(limit, len(inds)))
	matched := 0
	for _, i := range inds {
		bySource[firstNonEmpty(i.Source, "manual")]++
		if q != "" && !strings.Contains(strings.ToLower(i.Value), q) && !strings.Contains(strings.ToLower(i.Threat), q) && !strings.Contains(strings.ToLower(i.Source), q) {
			continue
		}
		matched++
		if len(out) < limit {
			out = append(out, i)
		}
	}
	writeJSON(w, 200, map[string]any{"indicators": out, "matched": matched, "total": len(inds), "by_source": bySource, "loaded": s.Engine.Intel().Len()})
	return nil
}

// POST /intel {indicators:[{type,value,source,severity,description,expires_days}], tenant_id} or {text:"one per line", type?, source}
func (s *Server) addIntel(w http.ResponseWriter, r *http.Request, rc *reqCtx) error {
	var b struct {
		TenantID   string `json:"tenant_id"`
		Indicators []struct {
			Type        string `json:"type"`
			Value       string `json:"value"`
			Source      string `json:"source"`
			Severity    uint8  `json:"severity"`
			Description string `json:"description"`
			ExpiresDays int    `json:"expires_days"`
		} `json:"indicators"`
		Text        string `json:"text"`
		Source      string `json:"source"`
		Severity    uint8  `json:"severity"`
		ExpiresDays int    `json:"expires_days"`
	}
	if err := decode(r, &b); err != nil {
		return err
	}
	if !rc.P.IsProvider() {
		b.TenantID = rc.P.TenantID
	}
	type in struct {
		typ, val, src, desc string
		sev                 uint8
		exp                 int
	}
	var items []in
	for _, i := range b.Indicators {
		items = append(items, in{i.Type, i.Value, i.Source, i.Description, i.Severity, i.ExpiresDays})
	}
	for _, line := range strings.Split(b.Text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		items = append(items, in{"", strings.Fields(line)[0], b.Source, "", b.Severity, b.ExpiresDays})
	}
	if len(items) == 0 || len(items) > 100_000 {
		return errf(400, "provide 1-100000 indicators")
	}
	added := 0
	var rejected []string
	for _, it := range items {
		typ := strings.ToLower(it.typ)
		if typ == "" {
			typ = guessIOC(it.val)
		}
		if typ == "" || !validIOC(typ, it.val) {
			if len(rejected) < 20 {
				rejected = append(rejected, it.val)
			}
			continue
		}
		ind := &meta.Indicator{TenantID: b.TenantID, Type: typ, Value: it.val, Source: firstNonEmpty(it.src, "manual"), Severity: it.sev, Description: it.desc}
		if it.exp > 0 {
			ind.ExpiresAt = time.Now().Add(time.Duration(it.exp) * 24 * time.Hour)
		}
		if err := s.Meta.PutIndicator(r.Context(), ind); err != nil {
			return err
		}
		added++
	}
	if err := s.ReloadIntel(r.Context()); err != nil {
		return err
	}
	s.audit(r, rc, b.TenantID, "create", "intel", "", strings.TrimSpace(strings.Join([]string{"added", itoa(added)}, " ")))
	writeJSON(w, 200, map[string]any{"added": added, "rejected": rejected})
	return nil
}

func itoa(n int) string { return strconv.Itoa(n) }

func guessIOC(v string) string {
	v = strings.TrimSpace(v)
	switch {
	case net.ParseIP(v) != nil:
		return "ip"
	case strings.Contains(v, "/") && !strings.Contains(v, "://"):
		if _, _, err := net.ParseCIDR(v); err == nil {
			return "cidr"
		}
	case strings.Contains(v, "://"):
		return "url"
	case isHex(v) && (len(v) == 32 || len(v) == 40 || len(v) == 64):
		return "hash"
	case strings.Contains(v, ".") && !strings.ContainsAny(v, " @"):
		return "domain"
	}
	return ""
}

func validIOC(typ, v string) bool {
	switch typ {
	case "ip":
		return net.ParseIP(v) != nil
	case "cidr":
		_, _, err := net.ParseCIDR(v)
		return err == nil
	case "hash":
		return isHex(v) && (len(v) == 32 || len(v) == 40 || len(v) == 64)
	case "domain":
		return len(v) < 254 && strings.Contains(v, ".") && !strings.ContainsAny(v, " /@")
	case "url":
		return strings.Contains(v, "://") && len(v) < 2048
	}
	return false
}

func isHex(s string) bool {
	for _, c := range s {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F') {
			return false
		}
	}
	return s != ""
}

func (s *Server) deleteIntel(w http.ResponseWriter, r *http.Request, rc *reqCtx) error {
	sc := rc.MS
	if !rc.P.IsProvider() {
		sc = meta.Scope{Tenants: []string{rc.P.TenantID}}
	}
	if err := s.Meta.DeleteIndicator(r.Context(), sc, r.PathValue("id")); err != nil {
		return err
	}
	_ = s.ReloadIntel(r.Context())
	writeJSON(w, 200, map[string]string{"status": "deleted"})
	return nil
}

// ---------------------------------------------------------------------------
// notifications

func (s *Server) listNotifications(w http.ResponseWriter, r *http.Request, rc *reqCtx) error {
	ns, err := s.Meta.ListNotifications(r.Context(), rc.MS)
	if err != nil {
		return err
	}
	out := make([]meta.Notification, 0, len(ns))
	for _, n := range ns {
		out = append(out, n.Public())
	}
	writeJSON(w, 200, map[string]any{"notifications": out})
	return nil
}

func (s *Server) createNotification(w http.ResponseWriter, r *http.Request, rc *reqCtx) error {
	var b struct {
		TenantID    string   `json:"tenant_id"`
		Name        string   `json:"name"`
		Type        string   `json:"type"`
		URL         string   `json:"url"`
		Secret      string   `json:"secret"`
		MinSeverity uint8    `json:"min_severity"`
		Events      []string `json:"events"`
	}
	if err := decode(r, &b); err != nil {
		return err
	}
	if !rc.P.IsProvider() {
		b.TenantID = rc.P.TenantID
	}
	switch b.Type {
	case "webhook", "teams", "slack":
	default:
		return errf(400, "type must be webhook, teams or slack")
	}
	if !strings.HasPrefix(b.URL, "https://") && !(s.Cfg.Demo && strings.HasPrefix(b.URL, "http://")) {
		return errf(400, "url must be https")
	}
	if b.Name == "" {
		b.Name = b.Type
	}
	if b.MinSeverity == 0 {
		b.MinSeverity = schema.SevHigh
	}
	n := &meta.Notification{TenantID: b.TenantID, Name: b.Name, Type: b.Type, MinSeverity: b.MinSeverity, Events: b.Events, Enabled: true}
	if err := s.Meta.PutNotification(r.Context(), n, b.URL, b.Secret); err != nil {
		return err
	}
	s.audit(r, rc, b.TenantID, "create", "notification", n.ID, n.Name)
	writeJSON(w, 201, n.Public())
	return nil
}

func (s *Server) deleteNotification(w http.ResponseWriter, r *http.Request, rc *reqCtx) error {
	if err := s.Meta.DeleteNotification(r.Context(), rc.MS, r.PathValue("id")); err != nil {
		return err
	}
	writeJSON(w, 200, map[string]string{"status": "deleted"})
	return nil
}

func (s *Server) testNotification(w http.ResponseWriter, r *http.Request, rc *reqCtx) error {
	n, err := s.Meta.GetNotification(r.Context(), rc.MS, r.PathValue("id"))
	if err != nil {
		return err
	}
	tenant := firstNonEmpty(n.TenantID, "test")
	in := &meta.Incident{ID: "test", TenantID: tenant, Number: 0, Title: "Test notification from Logged", Severity: schema.SevHigh, Score: 70,
		Summary: "If you can read this, the channel works.", Tactics: []string{"initial-access"}, AlertIDs: []string{"a"}}
	err = s.Notify.Send(r.Context(), n, correlate.Notice{Kind: correlate.EvIncidentCreated, Incident: in})
	resp := map[string]any{"ok": err == nil}
	if err != nil {
		resp["error"] = err.Error()
	}
	writeJSON(w, 200, resp)
	return nil
}

// ---------------------------------------------------------------------------
// vulnerabilities (import from scanners; foundation for built-in scanning)

func (s *Server) listVulns(w http.ResponseWriter, r *http.Request, rc *reqCtx) error {
	vs, err := s.Meta.ListVulnerabilities(r.Context(), meta.Scope{Tenants: rc.MS.Tenants, All: rc.MS.All}, r.URL.Query().Get("status"), intParam(r, "limit", 500, 5000))
	if err != nil {
		return err
	}
	// counts cover every open finding, not just the page returned
	openVs, err := s.Meta.ListVulnerabilities(r.Context(), meta.Scope{Tenants: rc.MS.Tenants, All: rc.MS.All}, "open", 200000)
	if err != nil {
		return err
	}
	bySev := map[string]int{}
	for _, v := range openVs {
		bySev[schema.SeverityName(v.Severity)]++
	}
	writeJSON(w, 200, map[string]any{"vulnerabilities": vs, "open_by_severity": bySev})
	return nil
}

func (s *Server) importVulns(w http.ResponseWriter, r *http.Request, rc *reqCtx) error {
	if rc.Tenant == "all" {
		return errf(400, "import into one tenant")
	}
	var b struct {
		Scanner  string               `json:"scanner"`
		Findings []meta.Vulnerability `json:"findings"`
	}
	if err := decode(r, &b); err != nil {
		return err
	}
	if len(b.Findings) == 0 || len(b.Findings) > 50000 {
		return errf(400, "provide 1-50000 findings")
	}
	for i := range b.Findings {
		v := &b.Findings[i]
		v.TenantID = rc.Tenant
		v.Scanner = firstNonEmpty(v.Scanner, b.Scanner, "import")
		if v.Severity == 0 {
			switch {
			case v.CVSS >= 9:
				v.Severity = schema.SevCritical
			case v.CVSS >= 7:
				v.Severity = schema.SevHigh
			case v.CVSS >= 4:
				v.Severity = schema.SevMedium
			case v.CVSS > 0:
				v.Severity = schema.SevLow
			default:
				v.Severity = schema.SevInfo
			}
		}
		if v.Title == "" {
			v.Title = v.CVE
		}
		if err := s.Meta.UpsertVulnerability(r.Context(), v); err != nil {
			return err
		}
	}
	s.audit(r, rc, rc.Tenant, "import", "vulnerabilities", "", itoa(len(b.Findings)))
	s.refreshHostRisk(r.Context(), rc.Tenant)
	writeJSON(w, 200, map[string]int{"imported": len(b.Findings)})
	return nil
}

// ---------------------------------------------------------------------------
// BlackHawk OneVision integration — compact, stable client-view summaries.

type ovPosture struct {
	TenantID       string         `json:"tenant_id"`
	Name           string         `json:"name"`
	Score          int            `json:"score"`
	Grade          string         `json:"grade"`
	OpenIncidents  map[string]int `json:"open_incidents"`
	Alerts24h      int            `json:"alerts_24h"`
	Alerts7d       int            `json:"alerts_7d"`
	Events24h      float64        `json:"events_24h"`
	LastEvent      *time.Time     `json:"last_event,omitempty"`
	Collectors     map[string]int `json:"collectors"`
	ConnectorError int            `json:"connector_errors"`
	RetentionDays  int            `json:"retention_days"`
	MTTAMinutes    float64        `json:"mtta_minutes"`
	MTTRMinutes    float64        `json:"mttr_minutes"`
}

func grade(score int) string {
	switch {
	case score >= 85:
		return "green"
	case score >= 70:
		return "yellow"
	}
	return "red"
}

func (s *Server) posture(ctx context.Context, t meta.Tenant) ovPosture {
	now := time.Now().UTC()
	sc := meta.Scope{Tenants: []string{t.ID}}
	p := ovPosture{TenantID: t.ID, Name: t.Name, OpenIncidents: map[string]int{}, Collectors: map[string]int{}, RetentionDays: t.RetentionDays}
	var open, recent []meta.Incident
	var collectors []meta.Collector
	var conns []meta.Connector
	var lastRows []store.AggRow
	par(
		func() {
			open, _ = s.Meta.ListIncidents(ctx, sc, meta.IncidentFilter{Status: openIncidentStatuses, Limit: 500})
		},
		func() {
			recent, _ = s.Meta.ListIncidents(ctx, sc, meta.IncidentFilter{From: now.Add(-30 * 24 * time.Hour), Limit: 1000})
		},
		func() { p.Alerts24h, _ = s.Meta.CountAlerts(ctx, sc, meta.AlertFilter{From: now.Add(-24 * time.Hour)}) },
		func() {
			p.Alerts7d, _ = s.Meta.CountAlerts(ctx, sc, meta.AlertFilter{From: now.Add(-7 * 24 * time.Hour)})
		},
		func() { collectors, _ = s.Meta.ListCollectors(ctx, sc) },
		func() { conns, _ = s.Meta.ListConnectors(ctx, meta.AllScope) },
		func() {
			lastRows, _ = s.Store.Aggregate(ctx, store.AggRequest{Scope: store.Scope{Tenants: []string{t.ID}, From: now.Add(-24 * time.Hour), To: now},
				Aggs: []query.Agg{{Func: "count", Alias: "count"}, {Func: "max", Field: "ts", Alias: "last"}}})
		},
	)
	for _, in := range open {
		p.OpenIncidents[schema.SeverityName(in.Severity)]++
	}
	var ack, res []float64
	for _, in := range recent {
		if !in.AckedAt.IsZero() {
			ack = append(ack, in.AckedAt.Sub(in.CreatedAt).Minutes())
		}
		if !in.ResolvedAt.IsZero() {
			res = append(res, in.ResolvedAt.Sub(in.CreatedAt).Minutes())
		}
	}
	p.MTTAMinutes, p.MTTRMinutes = median(ack), median(res)
	down := 0
	for _, c := range collectors {
		st := c.Status(now)
		p.Collectors[st]++
		if st != "online" {
			down++
		}
	}
	for _, c := range conns {
		if c.Enabled && c.LastError != "" && (c.TenantID == t.ID || hasValue(c.TenantMap, t.ID)) {
			p.ConnectorError++
		}
	}
	if len(lastRows) > 0 {
		p.Events24h = lastRows[0].Values["count"]
		if v := lastRows[0].Values["last"]; v > 0 {
			lt := time.UnixMilli(int64(v)).UTC()
			p.LastEvent = &lt
		}
	}
	p.Score = health(p.OpenIncidents, down, p.ConnectorError, p.LastEvent, now)
	p.Grade = grade(p.Score)
	return p
}

func median(xs []float64) float64 {
	if len(xs) == 0 {
		return 0
	}
	sort.Float64s(xs)
	m := xs[len(xs)/2]
	if len(xs)%2 == 0 {
		m = (xs[len(xs)/2-1] + m) / 2
	}
	return float64(int(m*10)) / 10
}

// GET /onevision/tenants — posture for every tenant the key/user can see.
func (s *Server) ovTenants(w http.ResponseWriter, r *http.Request, rc *reqCtx) error {
	ts, err := s.Meta.ListTenants(r.Context(), rc.MS)
	if err != nil {
		return err
	}
	out := make([]ovPosture, len(ts))
	sem := make(chan struct{}, 8)
	done := make(chan struct{})
	for i := range ts {
		go func(i int) {
			sem <- struct{}{}
			out[i] = s.posture(r.Context(), ts[i])
			<-sem
			done <- struct{}{}
		}(i)
	}
	for range ts {
		<-done
	}
	writeJSON(w, 200, map[string]any{"tenants": out, "generated_at": time.Now().UTC()})
	return nil
}

// GET /onevision/tenants/{tenant}/summary — client view card + trends for OneVision.
func (s *Server) ovSummary(w http.ResponseWriter, r *http.Request, rc *reqCtx) error {
	if rc.Tenant == "all" {
		return errf(400, "summary is per tenant")
	}
	t, err := s.Meta.GetTenant(r.Context(), meta.AllScope, rc.Tenant)
	if err != nil {
		return err
	}
	ctx := r.Context()
	now := time.Now().UTC()
	ss := store.Scope{Tenants: []string{t.ID}, From: now.Add(-7 * 24 * time.Hour), To: now}
	var p ovPosture
	var trend *store.HistResult
	var bySource, byCategory []map[string]any
	var incidents []meta.Incident
	var alerts []meta.Alert
	par(
		func() { p = s.posture(ctx, *t) },
		func() {
			trend, _ = s.Store.Histogram(ctx, store.HistRequest{Scope: ss, Span: 24 * time.Hour, By: "category", TopN: 6})
		},
		func() {
			bySource = s.aggRows(ctx, ss, aggSpec{by: []string{"source_type"}, aggs: []query.Agg{aCount}, limit: 20})
		},
		func() {
			byCategory = s.aggRows(ctx, ss, aggSpec{by: []string{"category"}, aggs: []query.Agg{aCount}, limit: 20})
		},
		func() {
			incidents, _ = s.Meta.ListIncidents(ctx, meta.Scope{Tenants: []string{t.ID}}, meta.IncidentFilter{Status: openIncidentStatuses, Limit: 10})
		},
		func() {
			alerts, _ = s.Meta.ListAlerts(ctx, meta.Scope{Tenants: []string{t.ID}}, meta.AlertFilter{From: now.Add(-7 * 24 * time.Hour), Limit: 2000})
		},
	)
	alertTrend := detectionsPerDay(alerts, trend, ss.From, ss.To)
	threats := map[string]int{}
	tactics := map[string]int{}
	for _, a := range alerts {
		threats[a.RuleName] += max(1, a.Count)
		for _, tc := range a.Tactics {
			tactics[tc]++
		}
	}
	type kv struct {
		Name  string `json:"name"`
		Count int    `json:"count"`
	}
	var top []kv
	for k, v := range threats {
		top = append(top, kv{k, v})
	}
	sort.Slice(top, func(i, j int) bool { return top[i].Count > top[j].Count })
	if len(top) > 8 {
		top = top[:8]
	}
	type inc struct {
		ID        string    `json:"id"`
		Number    int       `json:"number"`
		Title     string    `json:"title"`
		Summary   string    `json:"summary,omitempty"`
		Status    string    `json:"status"`
		Severity  string    `json:"severity"`
		Score     int       `json:"score"`
		Tactics   []string  `json:"tactics,omitempty"`
		Sources   []string  `json:"sources,omitempty"`
		Alerts    int       `json:"alert_count"`
		FirstSeen time.Time `json:"first_seen"`
		LastSeen  time.Time `json:"last_seen"`
		URL       string    `json:"url"`
	}
	var incs []inc
	for _, in := range incidents {
		incs = append(incs, inc{ID: in.ID, Number: in.Number, Title: in.Title, Summary: in.Summary, Status: in.Status, Severity: schema.SeverityName(in.Severity),
			Score: in.Score, Tactics: in.Tactics, Sources: in.Sources, Alerts: len(in.AlertIDs), FirstSeen: in.FirstSeen, LastSeen: in.LastSeen,
			URL: strings.TrimRight(s.Cfg.PublicURL, "/") + "/t/" + t.ID + "/incidents/" + in.ID})
	}
	writeJSON(w, 200, map[string]any{"posture": p, "event_trend_7d": trend, "security_trend_7d": alertTrend, "events_by_source_7d": bySource,
		"events_by_category_7d": byCategory, "top_threats_7d": top, "tactics_7d": tactics, "open_incidents": incs,
		"portal_url": strings.TrimRight(s.Cfg.PublicURL, "/") + "/t/" + t.ID, "generated_at": now})
	return nil
}

// detectionsPerDay counts new detections (alerts by first_seen) per UTC day and
// severity, on the same day buckets as the event trend so the two line up.
func detectionsPerDay(alerts []meta.Alert, like *store.HistResult, from, to time.Time) *store.HistResult {
	var buckets []time.Time
	if like != nil && len(like.Buckets) > 0 {
		buckets = like.Buckets
	} else {
		for d := from.UTC().Truncate(24 * time.Hour); !d.After(to); d = d.Add(24 * time.Hour) {
			buckets = append(buckets, d)
		}
	}
	out := &store.HistResult{Buckets: buckets, Span: int64((24 * time.Hour).Seconds())}
	idx := map[uint8]int{}
	for sev := uint8(5); sev >= 1; sev-- {
		idx[sev] = len(out.Series)
		out.Series = append(out.Series, store.Series{Name: schema.SeverityName(sev), Values: make([]float64, len(buckets))})
	}
	for _, a := range alerts {
		day := a.FirstSeen.UTC().Truncate(24 * time.Hour)
		for i, b := range buckets {
			if b.Equal(day) {
				sev := min(max(a.Severity, 1), 5)
				out.Series[idx[sev]].Values[i]++
				out.Series[idx[sev]].Total++
				break
			}
		}
	}
	kept := out.Series[:0]
	for _, se := range out.Series {
		if se.Total > 0 {
			kept = append(kept, se)
		}
	}
	out.Series = kept
	return out
}

func (s *Server) ovIncidents(w http.ResponseWriter, r *http.Request, rc *reqCtx) error {
	ins, err := s.Meta.ListIncidents(r.Context(), rc.MS, meta.IncidentFilter{Status: statusList(r, openIncidentStatuses), Limit: intParam(r, "limit", 50, 500)})
	if err != nil {
		return err
	}
	for i := range ins {
		ins[i].Timeline, ins[i].Comments = nil, nil
	}
	writeJSON(w, 200, map[string]any{"incidents": ins})
	return nil
}

//go:embed openapi.yaml
var openapiSpec []byte

func (s *Server) openapi(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/yaml")
	_, _ = w.Write(openapiSpec)
}
