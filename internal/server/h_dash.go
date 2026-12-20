package server

import (
	"context"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/bhd-cap/logged/internal/correlate"
	"github.com/bhd-cap/logged/internal/meta"
	"github.com/bhd-cap/logged/internal/query"
	"github.com/bhd-cap/logged/internal/schema"
	"github.com/bhd-cap/logged/internal/store"
)

// par runs functions concurrently and waits.
func par(fns ...func()) {
	var wg sync.WaitGroup
	for _, f := range fns {
		wg.Add(1)
		go func() { defer wg.Done(); f() }()
	}
	wg.Wait()
}

func mustFilter(q string) *query.Node {
	n, err := query.ParseFilter(q)
	if err != nil {
		panic(err)
	}
	return n
}

var (
	fNetwork  = mustFilter(`category:network`)
	fDenied   = mustFilter(`category:network action:deny`)
	fOutbound = mustFilter(`category:network direction:outbound`)
	fInbound  = mustFilter(`category:network direction:inbound`)
	fAuth     = mustFilter(`category:authentication`)
	fAuthFail = mustFilter(`category:authentication outcome:failure`)
	fAuthOK   = mustFilter(`category:authentication outcome:success`)
	fIAM      = mustFilter(`category:iam`)
	fIDS      = mustFilter(`category:ids OR category:alert`)
	fDNS      = mustFilter(`category:dns`)
	fWeb      = mustFilter(`category:web`)
)

type aggSpec struct {
	by    []string
	aggs  []query.Agg
	sort  string
	limit int
	f     *query.Node
}

func (s *Server) aggRows(ctx context.Context, ss store.Scope, a aggSpec) []map[string]any {
	req := store.AggRequest{Scope: ss, Filter: a.f, By: a.by, Aggs: a.aggs, Limit: a.limit}
	if a.sort != "" {
		req.Sort = []query.SortKey{{Field: a.sort, Desc: true}}
	}
	rows, err := s.Store.Aggregate(ctx, req)
	out := []map[string]any{}
	if err != nil {
		return out
	}
	for _, r := range rows {
		skip := false
		for _, b := range a.by {
			if v := r.Keys[b]; v == "" || v == "0" {
				skip = true
			}
		}
		if !skip {
			out = append(out, r.Flatten())
		}
	}
	return out
}

var (
	aCount    = query.Agg{Func: "count", Alias: "count"}
	aBytesOut = query.Agg{Func: "sum", Field: "bytes_out", Alias: "bytes_out"}
	aBytesIn  = query.Agg{Func: "sum", Field: "bytes_in", Alias: "bytes_in"}
)

// GET /tenants/{tenant}/dashboard — SOC overview.
func (s *Server) dashboard(w http.ResponseWriter, r *http.Request, rc *reqCtx) error {
	from, to, err := timeRange(r, 24*time.Hour)
	if err != nil {
		return err
	}
	ctx := r.Context()
	ss := rc.SS
	ss.From, ss.To = from, to
	prev := ss
	prev.From, prev.To = from.Add(-to.Sub(from)), from
	var (
		volume                               *store.HistResult
		total, prevTotal                     float64
		byCategory, bySource, topRules       []map[string]any
		sevRows                              []map[string]any
		openAlerts, openIncidents, newAlerts int
		incidents                            []meta.Incident
		alerts                               []meta.Alert
		denies, authFails                    float64
		collectors                           []meta.Collector
	)
	count := func(sc store.Scope, f *query.Node) float64 {
		rows, err := s.Store.Aggregate(ctx, store.AggRequest{Scope: sc, Filter: f})
		if err != nil || len(rows) == 0 {
			return 0
		}
		return rows[0].Values["count"]
	}
	par(
		func() { volume, _ = s.Store.Histogram(ctx, store.HistRequest{Scope: ss, By: "category", TopN: 7}) },
		func() { total = count(ss, nil) },
		func() { prevTotal = count(prev, nil) },
		func() { denies = count(ss, fDenied) },
		func() { authFails = count(ss, fAuthFail) },
		func() {
			byCategory = s.aggRows(ctx, ss, aggSpec{by: []string{"category"}, aggs: []query.Agg{aCount}, limit: 20})
		},
		func() {
			bySource = s.aggRows(ctx, ss, aggSpec{by: []string{"source_type"}, aggs: []query.Agg{aCount}, limit: 20})
		},
		func() {
			sevRows = s.aggRows(ctx, ss, aggSpec{by: []string{"severity"}, aggs: []query.Agg{aCount}, limit: 10, f: fIDS})
		},
		func() {
			openAlerts, _ = s.Meta.CountAlerts(ctx, rc.MS, meta.AlertFilter{Status: []string{meta.AlertNew, meta.AlertAcknowledged, meta.AlertInProgress}})
		},
		func() { newAlerts, _ = s.Meta.CountAlerts(ctx, rc.MS, meta.AlertFilter{From: from, To: to}) },
		func() {
			openIncidents, _ = s.Meta.CountIncidents(ctx, rc.MS, meta.IncidentFilter{Status: []string{meta.IncidentOpen, meta.IncidentInvestigating, meta.IncidentContained}})
		},
		func() {
			incidents, _ = s.Meta.ListIncidents(ctx, rc.MS, meta.IncidentFilter{Status: []string{meta.IncidentOpen, meta.IncidentInvestigating, meta.IncidentContained}, Limit: 8})
		},
		func() { alerts, _ = s.Meta.ListAlerts(ctx, rc.MS, meta.AlertFilter{From: from, To: to, Limit: 2000}) },
		func() { collectors, _ = s.Meta.ListCollectors(ctx, rc.MS) },
	)
	// alert breakdowns computed in-process
	bySev := map[string]int{}
	ruleCount := map[string]int{}
	ruleName := map[string]string{}
	tactics := map[string]int{}
	for _, a := range alerts {
		bySev[schema.SeverityName(a.Severity)]++
		ruleCount[a.RuleID] += max(1, a.Count)
		ruleName[a.RuleID] = a.RuleName
		for _, t := range a.Tactics {
			tactics[t]++
		}
	}
	for id, n := range ruleCount {
		topRules = append(topRules, map[string]any{"rule_id": id, "rule_name": ruleName[id], "count": n})
	}
	sort.Slice(topRules, func(i, j int) bool { return topRules[i]["count"].(int) > topRules[j]["count"].(int) })
	if len(topRules) > 8 {
		topRules = topRules[:8]
	}
	online := 0
	for _, c := range collectors {
		if c.Status(time.Now()) == "online" {
			online++
		}
	}
	var killchain []map[string]any
	for _, t := range correlate.KillChain {
		killchain = append(killchain, map[string]any{"tactic": t, "count": tactics[t]})
	}
	for i := range incidents {
		incidents[i].Timeline, incidents[i].Comments = nil, nil
	}
	eps := 0.0
	if d := to.Sub(from).Seconds(); d > 0 {
		eps = total / d
	}
	writeJSON(w, 200, map[string]any{
		"from": from, "to": to,
		"kpis": map[string]any{
			"events": total, "events_prev": prevTotal, "eps": eps, "open_alerts": openAlerts, "new_alerts": newAlerts,
			"open_incidents": openIncidents, "denied_connections": denies, "auth_failures": authFails,
			"collectors_online": online, "collectors_total": len(collectors),
		},
		"volume": volume, "by_category": byCategory, "by_source": bySource, "security_events_by_severity": sevRows,
		"alerts_by_severity": bySev, "top_rules": topRules, "kill_chain": killchain, "incidents": incidents,
	})
	return nil
}

// GET /tenants/{tenant}/ndr — network detection & response view.
func (s *Server) ndr(w http.ResponseWriter, r *http.Request, rc *reqCtx) error {
	from, to, err := timeRange(r, 24*time.Hour)
	if err != nil {
		return err
	}
	ctx := r.Context()
	ss := rc.SS
	ss.From, ss.To = from, to
	var traffic, denied, dns *store.HistResult
	var talkers, dests, ports, protos, apps, countries, inboundSrc, deniedSrc, directions, dnsTop, webTop, flows []map[string]any
	var bigFlows *store.SearchResult
	par(
		func() {
			traffic, _ = s.Store.Histogram(ctx, store.HistRequest{Scope: ss, Filter: fNetwork, Agg: query.Agg{Func: "sum", Field: "bytes_out", Alias: "bytes_out"}, By: "direction", TopN: 4})
		},
		func() {
			denied, _ = s.Store.Histogram(ctx, store.HistRequest{Scope: ss, Filter: fDenied, By: "direction", TopN: 4})
		},
		func() { dns, _ = s.Store.Histogram(ctx, store.HistRequest{Scope: ss, Filter: fDNS}) },
		func() {
			talkers = s.aggRows(ctx, ss, aggSpec{f: fOutbound, by: []string{"src_ip"}, aggs: []query.Agg{aBytesOut, aBytesIn, aCount, {Func: "dc", Field: "dst_ip", Alias: "peers"}}, sort: "bytes_out", limit: 10})
		},
		func() {
			dests = s.aggRows(ctx, ss, aggSpec{f: fOutbound, by: []string{"dst_ip", "dst_country"}, aggs: []query.Agg{aBytesOut, aCount, {Func: "dc", Field: "src_ip", Alias: "hosts"}}, sort: "bytes_out", limit: 10})
		},
		func() {
			ports = s.aggRows(ctx, ss, aggSpec{f: fNetwork, by: []string{"dst_port"}, aggs: []query.Agg{aCount, aBytesOut}, limit: 12})
		},
		func() {
			protos = s.aggRows(ctx, ss, aggSpec{f: fNetwork, by: []string{"protocol"}, aggs: []query.Agg{aCount}, limit: 8})
		},
		func() {
			apps = s.aggRows(ctx, ss, aggSpec{f: fNetwork, by: []string{"app"}, aggs: []query.Agg{aCount, aBytesOut}, sort: "bytes_out", limit: 10})
		},
		func() {
			countries = s.aggRows(ctx, ss, aggSpec{f: fOutbound, by: []string{"dst_country"}, aggs: []query.Agg{aCount, aBytesOut}, limit: 60})
		},
		func() {
			inboundSrc = s.aggRows(ctx, ss, aggSpec{f: fInbound, by: []string{"src_country"}, aggs: []query.Agg{aCount}, limit: 60})
		},
		func() {
			deniedSrc = s.aggRows(ctx, ss, aggSpec{f: fDenied, by: []string{"src_ip"}, aggs: []query.Agg{aCount, {Func: "dc", Field: "dst_port", Alias: "ports"}}, limit: 10})
		},
		func() {
			directions = s.aggRows(ctx, ss, aggSpec{f: fNetwork, by: []string{"direction"}, aggs: []query.Agg{aCount, aBytesOut, aBytesIn}, limit: 5})
		},
		func() {
			dnsTop = s.aggRows(ctx, ss, aggSpec{f: fDNS, by: []string{"attrs.dns_base_domain"}, aggs: []query.Agg{aCount, {Func: "dc", Field: "src_ip", Alias: "clients"}}, limit: 10})
		},
		func() {
			webTop = s.aggRows(ctx, ss, aggSpec{f: fWeb, by: []string{"domain"}, aggs: []query.Agg{aCount}, limit: 10})
		},
		func() {
			bigFlows, _ = s.Store.Search(ctx, store.SearchRequest{Scope: ss, Filter: fOutbound, Limit: 15, Sort: []query.SortKey{{Field: "bytes_out", Desc: true}}})
		},
	)
	if bigFlows != nil {
		for _, e := range bigFlows.Events {
			flows = append(flows, map[string]any{"ts": e.Timestamp, "src_ip": e.SrcIP, "src_host": e.SrcHost, "dst_ip": e.DstIP, "dst_port": e.DstPort,
				"protocol": e.Protocol, "app": e.Application, "bytes_out": e.BytesOut, "bytes_in": e.BytesIn, "duration_ms": e.DurationMs,
				"dst_country": e.DstCountry, "source_type": e.SourceType, "id": e.ID})
		}
	}
	ndrAlerts, _ := s.Meta.ListAlerts(ctx, rc.MS, meta.AlertFilter{From: from, To: to, Limit: 500})
	var netAlerts []meta.Alert
	for _, a := range ndrAlerts {
		if a.Source == "ndr" || a.Source == "intel" || strings.HasPrefix(a.RuleID, "bh-net") || strings.HasPrefix(a.RuleID, "bh-cp") {
			a.Sample = nil
			netAlerts = append(netAlerts, a)
		}
		if len(netAlerts) >= 20 {
			break
		}
	}
	writeJSON(w, 200, map[string]any{"from": from, "to": to, "traffic": traffic, "denied": denied, "dns": dns, "top_talkers": talkers,
		"top_destinations": dests, "top_ports": ports, "protocols": protos, "applications": apps, "dst_countries": countries,
		"src_countries_inbound": inboundSrc, "top_denied_sources": deniedSrc, "directions": directions, "top_dns_domains": dnsTop,
		"top_web_domains": webTop, "largest_flows": flows, "alerts": netAlerts})
	return nil
}

// GET /tenants/{tenant}/identity — authentication & IAM view (UEBA-lite).
func (s *Server) identity(w http.ResponseWriter, r *http.Request, rc *reqCtx) error {
	from, to, err := timeRange(r, 24*time.Hour)
	if err != nil {
		return err
	}
	ctx := r.Context()
	ss := rc.SS
	ss.From, ss.To = from, to
	var outcomes *store.HistResult
	var failUsers, failIPs, okCountries, failCountries, apps, sources, risky []map[string]any
	var iam *store.SearchResult
	var uniqueUsers float64
	par(
		func() {
			outcomes, _ = s.Store.Histogram(ctx, store.HistRequest{Scope: ss, Filter: fAuth, By: "outcome", TopN: 3})
		},
		func() {
			failUsers = s.aggRows(ctx, ss, aggSpec{f: fAuthFail, by: []string{"user"}, aggs: []query.Agg{aCount, {Func: "dc", Field: "src_ip", Alias: "sources"}}, limit: 10})
		},
		func() {
			failIPs = s.aggRows(ctx, ss, aggSpec{f: fAuthFail, by: []string{"src_ip", "src_country"}, aggs: []query.Agg{aCount, {Func: "dc", Field: "user", Alias: "users"}}, limit: 10})
		},
		func() {
			okCountries = s.aggRows(ctx, ss, aggSpec{f: fAuthOK, by: []string{"src_country"}, aggs: []query.Agg{aCount, {Func: "dc", Field: "user", Alias: "users"}}, limit: 40})
		},
		func() {
			failCountries = s.aggRows(ctx, ss, aggSpec{f: fAuthFail, by: []string{"src_country"}, aggs: []query.Agg{aCount}, limit: 40})
		},
		func() {
			apps = s.aggRows(ctx, ss, aggSpec{f: fAuth, by: []string{"app"}, aggs: []query.Agg{aCount}, limit: 10})
		},
		func() {
			sources = s.aggRows(ctx, ss, aggSpec{f: fAuth, by: []string{"source_type"}, aggs: []query.Agg{aCount}, limit: 10})
		},
		func() {
			risky = s.aggRows(ctx, ss, aggSpec{f: mustFilter(`category:authentication attrs.risk_level:(high OR medium)`), by: []string{"user", "attrs.risk_level"}, aggs: []query.Agg{aCount}, limit: 10})
		},
		func() {
			iam, _ = s.Store.Search(ctx, store.SearchRequest{Scope: ss, Filter: fIAM, Limit: 25})
		},
		func() {
			rows, err := s.Store.Aggregate(ctx, store.AggRequest{Scope: ss, Filter: fAuthOK, Aggs: []query.Agg{{Func: "dc", Field: "user", Alias: "users"}}})
			if err == nil && len(rows) > 0 {
				uniqueUsers = rows[0].Values["users"]
			}
		},
	)
	var changes []map[string]any
	if iam != nil {
		for _, e := range iam.Events {
			changes = append(changes, map[string]any{"ts": e.Timestamp, "action": e.Action, "user": e.User, "target_user": e.TargetUser,
				"group": e.Attrs["group"], "role": e.Attrs["role"], "host": e.Host, "source_type": e.SourceType, "privileged": e.HasTag("privileged_group") || e.HasTag("privileged_role"), "id": e.ID})
		}
	}
	writeJSON(w, 200, map[string]any{"from": from, "to": to, "outcomes": outcomes, "top_failed_users": failUsers, "top_failed_sources": failIPs,
		"success_countries": okCountries, "failure_countries": failCountries, "applications": apps, "sources": sources, "risky_signins": risky,
		"iam_changes": changes, "unique_users": uniqueUsers})
	return nil
}

// GET /tenants/{tenant}/sources — data source inventory and health.
func (s *Server) sources(w http.ResponseWriter, r *http.Request, rc *reqCtx) error {
	from, to, err := timeRange(r, 24*time.Hour)
	if err != nil {
		return err
	}
	ss := rc.SS
	ss.From, ss.To = from, to
	rows, err := s.Store.Aggregate(r.Context(), store.AggRequest{Scope: ss, By: []string{"tenant_id", "source_type", "source_ip", "host"},
		Aggs: []query.Agg{aCount, {Func: "max", Field: "ts", Alias: "last"}, {Func: "min", Field: "ts", Alias: "first"}}, Limit: 2000})
	if err != nil {
		return err
	}
	now := time.Now()
	out := make([]map[string]any, 0, len(rows))
	for _, row := range rows {
		last := time.UnixMilli(int64(row.Values["last"])).UTC()
		status := "active"
		switch {
		case now.Sub(last) > 6*time.Hour:
			status = "silent"
		case now.Sub(last) > time.Hour:
			status = "quiet"
		}
		out = append(out, map[string]any{"tenant_id": row.Keys["tenant_id"], "source_type": row.Keys["source_type"], "source_ip": row.Keys["source_ip"],
			"host": row.Keys["host"], "events": row.Values["count"], "last_seen": last, "first_seen": time.UnixMilli(int64(row.Values["first"])).UTC(),
			"eps": row.Values["count"] / to.Sub(from).Seconds(), "status": status})
	}
	collectors, _ := s.Meta.ListCollectors(r.Context(), rc.MS)
	var upd map[string]map[string]any
	if rc.P.IsProvider() {
		upd = s.collectorUpdateViews(r.Context(), collectors)
	}
	var cols []map[string]any
	for _, c := range collectors {
		row := map[string]any{"collector": c.Public(), "status": c.Status(now)}
		if u := upd[c.ID]; u != nil {
			row["update"] = u
		}
		cols = append(cols, row)
	}
	conns, _ := s.Meta.ListConnectors(r.Context(), rc.MS)
	var cs []map[string]any
	for _, c := range conns {
		if rc.Tenant != "all" && c.TenantID != rc.Tenant && !(c.TenantID == "" && hasValue(c.TenantMap, rc.Tenant)) {
			continue
		}
		pc := c.Public()
		if !rc.P.IsProvider() {
			pc.TenantMap, pc.UnmappedOrgs, pc.Config = nil, nil, nil
		}
		cs = append(cs, map[string]any{"connector": pc, "healthy": c.LastError == "" && !c.LastSuccess.IsZero()})
	}
	writeJSON(w, 200, map[string]any{"from": from, "to": to, "sources": out, "collectors": cols, "connectors": cs})
	return nil
}

func hasValue(m map[string]string, v string) bool {
	for _, x := range m {
		if x == v {
			return true
		}
	}
	return false
}

// GET /tenants/{tenant}/mitre — ATT&CK coverage (rules) vs. activity (alerts).
func (s *Server) mitre(w http.ResponseWriter, r *http.Request, rc *reqCtx) error {
	from, to, err := timeRange(r, 30*24*time.Hour)
	if err != nil {
		return err
	}
	alerts, err := s.Meta.ListAlerts(r.Context(), rc.MS, meta.AlertFilter{From: from, To: to, Limit: 5000})
	if err != nil {
		return err
	}
	type cell struct {
		Tactic     string   `json:"tactic"`
		Rules      int      `json:"rules"`
		Alerts     int      `json:"alerts"`
		Techniques []string `json:"techniques"`
	}
	cells := map[string]*cell{}
	for _, t := range correlate.KillChain {
		cells[t] = &cell{Tactic: t}
	}
	techSeen := map[string]map[string]bool{}
	for _, rl := range s.Engine.Rules() {
		for _, t := range rl.Tactics {
			if c := cells[t]; c != nil {
				c.Rules++
				if techSeen[t] == nil {
					techSeen[t] = map[string]bool{}
				}
				for _, tech := range rl.Techniques {
					if !techSeen[t][tech] {
						techSeen[t][tech] = true
						c.Techniques = append(c.Techniques, tech)
					}
				}
			}
		}
	}
	for _, a := range alerts {
		for _, t := range a.Tactics {
			if c := cells[t]; c != nil {
				c.Alerts++
			}
		}
	}
	out := make([]*cell, 0, len(cells))
	for _, t := range correlate.KillChain {
		sort.Strings(cells[t].Techniques)
		out = append(out, cells[t])
	}
	writeJSON(w, 200, map[string]any{"from": from, "to": to, "tactics": out})
	return nil
}

// GET /overview — provider fleet view across all accessible tenants.
func (s *Server) overview(w http.ResponseWriter, r *http.Request, rc *reqCtx) error {
	if !rc.P.IsProvider() {
		return errForbidden
	}
	from, to, err := timeRange(r, 24*time.Hour)
	if err != nil {
		return err
	}
	ctx := r.Context()
	ss := rc.SS
	ss.From, ss.To = from, to
	var tenants []meta.Tenant
	var events, lastSeen []map[string]any
	var incidents []meta.Incident
	var openAlerts []meta.Alert
	var collectors []meta.Collector
	var connectorsList []meta.Connector
	var volume *store.HistResult
	par(
		func() { tenants, _ = s.Meta.ListTenants(ctx, rc.MS) },
		func() {
			events = s.aggRows(ctx, ss, aggSpec{by: []string{"tenant_id"}, aggs: []query.Agg{aCount, {Func: "dc", Field: "source_type", Alias: "sources"}}, limit: 5000})
		},
		func() {
			lastSeen = s.aggRows(ctx, store.Scope{AllTenants: ss.AllTenants, Tenants: ss.Tenants, From: to.Add(-7 * 24 * time.Hour), To: to},
				aggSpec{by: []string{"tenant_id"}, aggs: []query.Agg{{Func: "max", Field: "ts", Alias: "last"}}, limit: 5000})
		},
		func() {
			incidents, _ = s.Meta.ListIncidents(ctx, rc.MS, meta.IncidentFilter{Status: []string{meta.IncidentOpen, meta.IncidentInvestigating, meta.IncidentContained}, Limit: 1000})
		},
		func() {
			openAlerts, _ = s.Meta.ListAlerts(ctx, rc.MS, meta.AlertFilter{Status: []string{meta.AlertNew, meta.AlertAcknowledged, meta.AlertInProgress}, Limit: 5000})
		},
		func() { collectors, _ = s.Meta.ListCollectors(ctx, rc.MS) },
		func() { connectorsList, _ = s.Meta.ListConnectors(ctx, rc.MS) },
		func() { volume, _ = s.Store.Histogram(ctx, store.HistRequest{Scope: ss, By: "tenant_id", TopN: 50}) },
	)
	eps := s.Pipe.EPS()
	type row struct {
		ID, Name, Status, Tier                      string
		Events                                      float64
		Sources                                     float64
		EPS                                         float64
		LastEvent                                   *time.Time
		OpenIncidents                               int
		IncidentsBySev                              map[string]int
		OpenAlerts                                  int
		CollectorsOnline, CollectorsTotal, ConnErrs int
		Health                                      int
		RetentionDays                               int
		TopIncident                                 string
	}
	rows := map[string]*row{}
	for _, t := range tenants {
		rows[t.ID] = &row{ID: t.ID, Name: t.Name, Status: t.Status, Tier: t.Tier, IncidentsBySev: map[string]int{}, RetentionDays: t.RetentionDays, EPS: eps[t.ID]}
	}
	for _, e := range events {
		if rw := rows[e["tenant_id"].(string)]; rw != nil {
			rw.Events, _ = e["count"].(float64)
			rw.Sources, _ = e["sources"].(float64)
		}
	}
	for _, e := range lastSeen {
		if rw := rows[e["tenant_id"].(string)]; rw != nil {
			if v, _ := e["last"].(float64); v > 0 {
				t := time.UnixMilli(int64(v)).UTC()
				rw.LastEvent = &t
			}
		}
	}
	var maxSev = map[string]uint8{}
	for _, in := range incidents {
		if rw := rows[in.TenantID]; rw != nil {
			rw.OpenIncidents++
			rw.IncidentsBySev[schema.SeverityName(in.Severity)]++
			if in.Severity > maxSev[in.TenantID] {
				maxSev[in.TenantID] = in.Severity
				rw.TopIncident = in.Title
			}
		}
	}
	for _, a := range openAlerts {
		if rw := rows[a.TenantID]; rw != nil {
			rw.OpenAlerts++
		}
	}
	now := time.Now()
	online := 0
	for _, c := range collectors {
		if rw := rows[c.TenantID]; rw != nil {
			rw.CollectorsTotal++
			if c.Status(now) == "online" {
				rw.CollectorsOnline++
				online++
			}
		}
	}
	connErr := 0
	for _, c := range connectorsList {
		if c.Enabled && c.LastError != "" {
			connErr++
			if rw := rows[c.TenantID]; rw != nil {
				rw.ConnErrs++
			}
			for _, t := range c.TenantMap {
				if rw := rows[t]; rw != nil {
					rw.ConnErrs++
				}
			}
		}
	}
	list := make([]*row, 0, len(rows))
	var totEvents float64
	sevTotals := map[string]int{}
	for _, rw := range rows {
		rw.Health = health(rw.IncidentsBySev, rw.CollectorsTotal-rw.CollectorsOnline, rw.ConnErrs, rw.LastEvent, now)
		totEvents += rw.Events
		for k, v := range rw.IncidentsBySev {
			sevTotals[k] += v
		}
		list = append(list, rw)
	}
	sort.Slice(list, func(i, j int) bool {
		if list[i].Health != list[j].Health {
			return list[i].Health < list[j].Health
		}
		return list[i].Name < list[j].Name
	})
	totalEPS := 0.0
	for _, v := range eps {
		totalEPS += v
	}
	// the queue is priority order: score (which includes host risk), then recency
	sort.SliceStable(incidents, func(i, j int) bool {
		if incidents[i].Score != incidents[j].Score {
			return incidents[i].Score > incidents[j].Score
		}
		return incidents[i].LastSeen.After(incidents[j].LastSeen)
	})
	var recent []meta.Incident
	for _, in := range incidents {
		in.Timeline, in.Comments = nil, nil
		recent = append(recent, in)
		if len(recent) >= 10 {
			break
		}
	}
	writeJSON(w, 200, map[string]any{"from": from, "to": to, "tenants": list, "volume": volume, "recent_incidents": recent,
		"totals": map[string]any{"tenants": len(list), "events": totEvents, "eps": totalEPS, "open_incidents": len(incidents),
			"open_alerts": len(openAlerts), "incidents_by_severity": sevTotals, "collectors_online": online, "collectors_total": len(collectors),
			"connector_errors": connErr}})
	return nil
}

// health is a 0-100 posture score; lower means needs attention.
func health(bySev map[string]int, collectorsDown, connErrs int, last *time.Time, now time.Time) int {
	h := 100 - 25*bySev["critical"] - 12*bySev["high"] - 4*bySev["medium"] - 1*bySev["low"] - 8*collectorsDown - 5*connErrs
	if last == nil || now.Sub(*last) > 24*time.Hour {
		h -= 20
	}
	return max(0, min(100, h))
}
