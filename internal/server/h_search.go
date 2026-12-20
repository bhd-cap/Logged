package server

import (
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/bhd-cap/logged/internal/meta"
	"github.com/bhd-cap/logged/internal/query"
	"github.com/bhd-cap/logged/internal/schema"
	"github.com/bhd-cap/logged/internal/store"
)

type searchBody struct {
	Query     string `json:"query"`
	From      string `json:"from"`
	To        string `json:"to"`
	Range     string `json:"range"`
	Limit     int    `json:"limit"`
	Offset    int    `json:"offset"`
	Histogram bool   `json:"histogram"`
}

func (b searchBody) window() (time.Time, time.Time, error) {
	now := time.Now().UTC()
	// Default end is slightly in the future so devices whose clocks run a few
	// minutes fast are still visible in "last N minutes" searches.
	to := now.Add(5 * time.Minute)
	if b.To != "" {
		t, ok := query.ParseTime(b.To, now)
		if !ok {
			return to, to, errf(400, "bad 'to'")
		}
		to = t
	}
	from := now.Add(-24 * time.Hour)
	if b.Range != "" {
		d, err := query.ParseDuration(b.Range)
		if err != nil {
			return to, to, errf(400, "bad 'range'")
		}
		from = now.Add(-d)
		if b.To != "" {
			from = to.Add(-d)
		}
	}
	if b.From != "" {
		t, ok := query.ParseTime(b.From, now)
		if !ok {
			return to, to, errf(400, "bad 'from'")
		}
		from = t
	}
	if !from.Before(to) {
		return to, to, errf(400, "'from' must be before 'to'")
	}
	return from, to, nil
}

// POST /api/v1/tenants/{tenant}/search
func (s *Server) search(w http.ResponseWriter, r *http.Request, rc *reqCtx) error {
	var b searchBody
	if err := decode(r, &b); err != nil {
		return err
	}
	if len(b.Query) > 8192 {
		return errf(400, "query too long")
	}
	q, err := query.Parse(b.Query)
	if err != nil {
		return errf(400, "%v", err)
	}
	from, to, err := b.window()
	if err != nil {
		return err
	}
	ss := rc.SS
	ss.From, ss.To = from, to
	p := q.Plan()
	start := time.Now()
	switch p.Kind {
	case query.PlanStats:
		rows, err := s.Store.Aggregate(r.Context(), store.AggRequest{Scope: ss, Filter: p.Filter, By: p.By, Aggs: p.Aggs, Sort: p.Sort, Limit: max(p.Limit, b.Limit)})
		if err != nil {
			return errf(400, "%v", err)
		}
		cols := append([]string{}, p.By...)
		for _, a := range p.Aggs {
			cols = append(cols, a.Alias)
		}
		flat := make([]map[string]any, 0, len(rows))
		for _, row := range rows {
			flat = append(flat, row.Flatten())
		}
		writeJSON(w, 200, map[string]any{"kind": "stats", "columns": cols, "rows": flat, "took_ms": time.Since(start).Milliseconds(), "from": from, "to": to})
	case query.PlanTimechart:
		by := ""
		if len(p.By) > 0 {
			by = p.By[0]
		}
		h, err := s.Store.Histogram(r.Context(), store.HistRequest{Scope: ss, Filter: p.Filter, Span: p.Span, By: by, Agg: p.Aggs[0], TopN: max(p.Limit, 8)})
		if err != nil {
			return errf(400, "%v", err)
		}
		writeJSON(w, 200, map[string]any{"kind": "timechart", "histogram": h, "took_ms": time.Since(start).Milliseconds(), "from": from, "to": to})
	default:
		limit := b.Limit
		if p.Limit > 0 {
			limit = p.Limit
		}
		res, err := s.Store.Search(r.Context(), store.SearchRequest{Scope: ss, Filter: p.Filter, Limit: limit, Offset: b.Offset, Sort: p.Sort})
		if err != nil {
			return errf(400, "%v", err)
		}
		out := map[string]any{"kind": "search", "events": project(res.Events, p.Fields), "total": res.Total, "took_ms": time.Since(start).Milliseconds(),
			"from": from, "to": to, "fields": p.Fields}
		if b.Histogram {
			h, err := s.Store.Histogram(r.Context(), store.HistRequest{Scope: ss, Filter: p.Filter, Span: store.AutoSpan(from, to)})
			if err == nil {
				out["histogram"] = h
			}
		}
		writeJSON(w, 200, out)
	}
	return nil
}

// project trims events to requested fields (always keeping id/ts/tenant).
func project(evs []schema.Event, fields []string) any {
	if evs == nil {
		evs = []schema.Event{}
	}
	if len(fields) == 0 {
		return evs
	}
	out := make([]map[string]any, 0, len(evs))
	for i := range evs {
		e := &evs[i]
		m := map[string]any{"id": e.ID, "ts": e.Timestamp, "tenant_id": e.TenantID}
		for _, f := range fields {
			if v, ok := e.Get(f); ok {
				m[f] = v
			}
		}
		out = append(out, m)
	}
	return out
}

func (s *Server) getEvent(w http.ResponseWriter, r *http.Request, rc *reqCtx) error {
	e, err := s.Store.Get(r.Context(), rc.SS, r.PathValue("id"))
	if err != nil {
		return err
	}
	writeJSON(w, 200, e)
	return nil
}

// GET /fields — field catalogue for the search sidebar (columns + attributes seen recently).
func (s *Server) fields(w http.ResponseWriter, r *http.Request, rc *reqCtx) error {
	from, to, err := timeRange(r, time.Hour)
	if err != nil {
		return err
	}
	ss := rc.SS
	ss.From, ss.To = from, to
	res, err := s.Store.Search(r.Context(), store.SearchRequest{Scope: ss, Limit: 500})
	if err != nil {
		return err
	}
	counts := map[string]int{}
	for _, e := range res.Events {
		for k := range e.Attrs {
			counts[k]++
		}
	}
	var attrs []string
	for k := range counts {
		attrs = append(attrs, k)
	}
	sort.Slice(attrs, func(i, j int) bool { return counts[attrs[i]] > counts[attrs[j]] })
	if len(attrs) > 150 {
		attrs = attrs[:150]
	}
	cols := make([]map[string]string, 0, len(schema.Columns))
	for _, c := range schema.Columns {
		if c == "raw" || c == "tenant_id" || c == "id" {
			continue
		}
		t := "string"
		switch {
		case schema.NumericColumns[c]:
			t = "number"
		case schema.IPColumns[c]:
			t = "ip"
		case schema.TimeColumns[c]:
			t = "time"
		}
		cols = append(cols, map[string]string{"name": c, "type": t})
	}
	writeJSON(w, 200, map[string]any{"columns": cols, "attributes": attrs})
	return nil
}

// GET /fields/{field}?query=&range= — top values (search sidebar, filters).
func (s *Server) fieldValues(w http.ResponseWriter, r *http.Request, rc *reqCtx) error {
	from, to, err := timeRange(r, 24*time.Hour)
	if err != nil {
		return err
	}
	f, err := query.ParseFilter(r.URL.Query().Get("query"))
	if err != nil {
		return errf(400, "%v", err)
	}
	field := r.PathValue("field")
	if name, isCol := schema.CanonicalField(field); !isCol {
		field = "attrs." + name
	}
	ss := rc.SS
	ss.From, ss.To = from, to
	rows, err := s.Store.Aggregate(r.Context(), store.AggRequest{Scope: ss, Filter: f, By: []string{field}, Limit: intParam(r, "limit", 10, 100)})
	if err != nil {
		return err
	}
	vals := make([]map[string]any, 0, len(rows))
	for _, row := range rows {
		if v := row.Keys[field]; v != "" && v != "0" {
			vals = append(vals, map[string]any{"value": v, "count": row.Values["count"]})
		}
	}
	writeJSON(w, 200, map[string]any{"field": field, "values": vals})
	return nil
}

// ---------------------------------------------------------------------------
// saved searches

func (s *Server) listSaved(w http.ResponseWriter, r *http.Request, rc *reqCtx) error {
	ss, err := s.Meta.ListSavedSearches(r.Context(), meta.Scope{Tenants: []string{rc.Tenant}, IncludeGlobal: true}, rc.P.ID)
	if err != nil {
		return err
	}
	writeJSON(w, 200, map[string]any{"saved_searches": ss})
	return nil
}

func (s *Server) createSaved(w http.ResponseWriter, r *http.Request, rc *reqCtx) error {
	var b struct {
		Name   string `json:"name"`
		Query  string `json:"query"`
		Range  string `json:"range"`
		Shared bool   `json:"shared"`
	}
	if err := decode(r, &b); err != nil {
		return err
	}
	if b.Name == "" || len(b.Query) > 8192 {
		return errf(400, "name required, query max 8KB")
	}
	if _, err := query.Parse(b.Query); err != nil {
		return errf(400, "%v", err)
	}
	tenant := rc.Tenant
	if tenant == "all" {
		tenant = ""
	}
	sv := &meta.SavedSearch{TenantID: tenant, UserID: rc.P.ID, Name: b.Name, Query: b.Query, Range: b.Range, Shared: b.Shared}
	if err := s.Meta.PutSavedSearch(r.Context(), sv); err != nil {
		return err
	}
	writeJSON(w, 201, sv)
	return nil
}

func (s *Server) deleteSaved(w http.ResponseWriter, r *http.Request, rc *reqCtx) error {
	if err := s.Meta.DeleteSavedSearch(r.Context(), meta.Scope{Tenants: []string{rc.Tenant}, IncludeGlobal: rc.P.IsProvider()}, r.PathValue("id")); err != nil {
		return err
	}
	writeJSON(w, 200, map[string]string{"status": "deleted"})
	return nil
}

// ---------------------------------------------------------------------------
// entity investigation (user / host / ip / domain / hash)

func entityFilter(kind, value string) (*query.Node, error) {
	fields := map[string][]string{
		"ip": {"src_ip", "dst_ip"}, "user": {"user", "target_user"}, "host": {"host", "src_host", "dst_host"},
		"domain": {"domain"}, "hash": {"file_hash"},
	}[kind]
	if fields == nil {
		return nil, errf(400, "entity kind must be ip, user, host, domain or hash")
	}
	var ors []*query.Node
	for _, f := range fields {
		cmp := query.CmpEq
		v := value
		if kind == "user" || kind == "host" {
			cmp = query.CmpContains // DOMAIN\user, user@domain, host.fqdn
		}
		n, err := query.NewCmp(f, cmp, v)
		if err != nil {
			return nil, err
		}
		ors = append(ors, n)
	}
	return query.Or(ors...), nil
}

func (s *Server) entity(w http.ResponseWriter, r *http.Request, rc *reqCtx) error {
	kind, value := r.PathValue("kind"), strings.TrimSpace(r.PathValue("value"))
	if value == "" || len(value) > 256 {
		return errf(400, "bad entity value")
	}
	f, err := entityFilter(kind, value)
	if err != nil {
		return err
	}
	from, to, err := timeRange(r, 7*24*time.Hour)
	if err != nil {
		return err
	}
	ss := rc.SS
	ss.From, ss.To = from, to
	ctx := r.Context()
	hist, err := s.Store.Histogram(ctx, store.HistRequest{Scope: ss, Filter: f, By: "category", TopN: 6})
	if err != nil {
		return err
	}
	agg := func(by string, aggs ...query.Agg) []map[string]any {
		rows, err := s.Store.Aggregate(ctx, store.AggRequest{Scope: ss, Filter: f, By: []string{by}, Aggs: aggs, Limit: 10})
		if err != nil {
			return nil
		}
		out := []map[string]any{}
		for _, row := range rows {
			if row.Keys[by] != "" && !strings.EqualFold(row.Keys[by], value) {
				out = append(out, row.Flatten())
			}
		}
		return out
	}
	span, err := s.Store.Aggregate(ctx, store.AggRequest{Scope: ss, Filter: f, Aggs: []query.Agg{{Func: "count", Alias: "events"}, {Func: "min", Field: "ts", Alias: "first"}, {Func: "max", Field: "ts", Alias: "last"}}})
	if err != nil {
		return err
	}
	summary := map[string]any{}
	if len(span) > 0 {
		summary["events"] = span[0].Values["events"]
		if span[0].Values["events"] > 0 {
			summary["first_seen"] = time.UnixMilli(int64(span[0].Values["first"])).UTC()
			summary["last_seen"] = time.UnixMilli(int64(span[0].Values["last"])).UTC()
		}
	}
	alerts, err := s.Meta.ListAlerts(ctx, rc.MS, meta.AlertFilter{From: from, Limit: 1000})
	if err != nil {
		return err
	}
	lv := strings.ToLower(value)
	related := []meta.Alert{} // never null in JSON: the dashboard reads alerts.length
	for _, a := range alerts {
		for _, v := range a.Entities[kind] {
			if v == lv || (kind == "user" && v == schema.NormalizeUser(lv)) || (kind == "host" && v == schema.NormalizeHost(lv)) {
				a.Sample = nil
				related = append(related, a)
				break
			}
		}
		if len(related) >= 50 {
			break
		}
	}
	writeJSON(w, 200, map[string]any{
		"kind": kind, "value": value, "summary": summary, "activity": hist,
		"top_users": agg("user"), "top_hosts": agg("host"), "top_src_ips": agg("src_ip"), "top_dst_ips": agg("dst_ip"),
		"top_ports": agg("dst_port"), "top_sources": agg("source_type"), "top_actions": agg("action"),
		"alerts": related, "query": f.String(),
	})
	return nil
}
