package server

import (
	"net/http"
	"strings"
	"time"

	"github.com/bhd-cap/logged/internal/meta"
	"github.com/bhd-cap/logged/internal/schema"
	"github.com/bhd-cap/logged/internal/store"
)

func statusList(r *http.Request, def []string) []string {
	v := r.URL.Query().Get("status")
	switch v {
	case "":
		return def
	case "all":
		return nil
	}
	return strings.Split(v, ",")
}

var openAlertStatuses = []string{meta.AlertNew, meta.AlertAcknowledged, meta.AlertInProgress}
var openIncidentStatuses = []string{meta.IncidentOpen, meta.IncidentInvestigating, meta.IncidentContained}

func (s *Server) listAlerts(w http.ResponseWriter, r *http.Request, rc *reqCtx) error {
	f := meta.AlertFilter{Status: statusList(r, nil), MinSev: uint8(intParam(r, "min_severity", 0, 5)), RuleID: r.URL.Query().Get("rule_id"),
		IncidentID: r.URL.Query().Get("incident_id"), Limit: intParam(r, "limit", 100, 1000), Offset: intParam(r, "offset", 0, 100000)}
	if r.URL.Query().Get("range") != "" || r.URL.Query().Get("from") != "" {
		from, to, err := timeRange(r, 24*time.Hour)
		if err != nil {
			return err
		}
		f.From, f.To = from, to
	}
	as, err := s.Meta.ListAlerts(r.Context(), rc.MS, f)
	if err != nil {
		return err
	}
	total, _ := s.Meta.CountAlerts(r.Context(), rc.MS, meta.AlertFilter{Status: f.Status, MinSev: f.MinSev, RuleID: f.RuleID, From: f.From, To: f.To})
	q := strings.ToLower(r.URL.Query().Get("q"))
	out := make([]meta.Alert, 0, len(as))
	for _, a := range as {
		if q != "" && !strings.Contains(strings.ToLower(a.Title+" "+a.RuleName), q) {
			continue
		}
		a.Sample = nil
		out = append(out, a)
	}
	writeJSON(w, 200, map[string]any{"alerts": out, "total": total})
	return nil
}

func (s *Server) getAlert(w http.ResponseWriter, r *http.Request, rc *reqCtx) error {
	a, err := s.Meta.GetAlert(r.Context(), rc.MS, r.PathValue("id"))
	if err != nil {
		return err
	}
	resp := map[string]any{"alert": a}
	if rc.P.Has("events:read") && len(a.EventIDs) > 0 {
		var evs []schema.Event
		for _, id := range a.EventIDs[:min(len(a.EventIDs), 20)] {
			if e, err := s.Store.Get(r.Context(), store.Scope{Tenants: []string{a.TenantID}}, id); err == nil {
				evs = append(evs, *e)
			}
		}
		resp["events"] = evs
	}
	writeJSON(w, 200, resp)
	return nil
}

func (s *Server) patchAlert(w http.ResponseWriter, r *http.Request, rc *reqCtx) error {
	a, err := s.Meta.GetAlert(r.Context(), rc.MS, r.PathValue("id"))
	if err != nil {
		return err
	}
	var b struct {
		Status   *string `json:"status"`
		Assignee *string `json:"assignee"`
	}
	if err := decode(r, &b); err != nil {
		return err
	}
	if b.Status != nil {
		switch *b.Status {
		case meta.AlertNew, meta.AlertAcknowledged, meta.AlertInProgress, meta.AlertResolved, meta.AlertFalsePositive:
			a.Status = *b.Status
		default:
			return errf(400, "invalid status")
		}
	}
	if b.Assignee != nil {
		a.Assignee = *b.Assignee
	}
	if err := s.Meta.PutAlert(r.Context(), a); err != nil {
		return err
	}
	s.audit(r, rc, a.TenantID, "update", "alert", a.ID, a.Status)
	writeJSON(w, 200, a)
	return nil
}

func (s *Server) listIncidents(w http.ResponseWriter, r *http.Request, rc *reqCtx) error {
	f := meta.IncidentFilter{Status: statusList(r, nil), MinSev: uint8(intParam(r, "min_severity", 0, 5)), Limit: intParam(r, "limit", 100, 1000), Offset: intParam(r, "offset", 0, 100000)}
	if r.URL.Query().Get("range") != "" || r.URL.Query().Get("from") != "" {
		from, to, err := timeRange(r, 7*24*time.Hour)
		if err != nil {
			return err
		}
		f.From, f.To = from, to
	}
	ins, err := s.Meta.ListIncidents(r.Context(), rc.MS, f)
	if err != nil {
		return err
	}
	total, _ := s.Meta.CountIncidents(r.Context(), rc.MS, meta.IncidentFilter{Status: f.Status, MinSev: f.MinSev, From: f.From, To: f.To})
	for i := range ins {
		ins[i].Timeline, ins[i].Comments = nil, nil
	}
	if ins == nil {
		ins = []meta.Incident{}
	}
	writeJSON(w, 200, map[string]any{"incidents": ins, "total": total})
	return nil
}

func (s *Server) getIncident(w http.ResponseWriter, r *http.Request, rc *reqCtx) error {
	in, err := s.Meta.GetIncident(r.Context(), rc.MS, r.PathValue("id"))
	if err != nil {
		return err
	}
	alerts, err := s.Meta.ListAlerts(r.Context(), meta.Scope{Tenants: []string{in.TenantID}}, meta.AlertFilter{IncidentID: in.ID, Limit: 500})
	if err != nil {
		return err
	}
	resp := map[string]any{"incident": in, "alerts": alerts}
	if rc.P.Has("events:read") {
		var evs []schema.Event
		seen := map[string]bool{}
		for _, a := range alerts {
			for _, id := range a.EventIDs {
				if len(evs) >= 60 || seen[id] {
					continue
				}
				seen[id] = true
				if e, err := s.Store.Get(r.Context(), store.Scope{Tenants: []string{in.TenantID}}, id); err == nil {
					evs = append(evs, *e)
				}
			}
		}
		resp["events"] = evs
	}
	writeJSON(w, 200, resp)
	return nil
}

func (s *Server) patchIncident(w http.ResponseWriter, r *http.Request, rc *reqCtx) error {
	in, err := s.Meta.GetIncident(r.Context(), rc.MS, r.PathValue("id"))
	if err != nil {
		return err
	}
	var b struct {
		Status     *string `json:"status"`
		Assignee   *string `json:"assignee"`
		Severity   *uint8  `json:"severity"`
		Title      *string `json:"title"`
		Resolution *string `json:"resolution"`
	}
	if err := decode(r, &b); err != nil {
		return err
	}
	now := time.Now().UTC()
	actor := firstNonEmpty(rc.P.Email, rc.P.Name)
	if b.Status != nil && *b.Status != in.Status {
		switch *b.Status {
		case meta.IncidentOpen, meta.IncidentInvestigating, meta.IncidentContained, meta.IncidentResolved, meta.IncidentFalsePositive:
		default:
			return errf(400, "invalid status")
		}
		if in.AckedAt.IsZero() && *b.Status != meta.IncidentOpen {
			in.AckedAt = now
		}
		if *b.Status == meta.IncidentResolved || *b.Status == meta.IncidentFalsePositive {
			in.ResolvedAt = now
			// close member alerts too
			alerts, _ := s.Meta.ListAlerts(r.Context(), meta.Scope{Tenants: []string{in.TenantID}}, meta.AlertFilter{IncidentID: in.ID, Limit: 1000})
			st := meta.AlertResolved
			if *b.Status == meta.IncidentFalsePositive {
				st = meta.AlertFalsePositive
			}
			for i := range alerts {
				alerts[i].Status = st
				_ = s.Meta.PutAlert(r.Context(), &alerts[i])
			}
		} else {
			in.ResolvedAt = time.Time{}
		}
		in.Timeline = append(in.Timeline, meta.TimelineEntry{At: now, Kind: "status", Text: in.Status + " → " + *b.Status, Actor: actor})
		in.Status = *b.Status
	}
	if b.Assignee != nil && *b.Assignee != in.Assignee {
		in.Assignee = *b.Assignee
		if in.AckedAt.IsZero() {
			in.AckedAt = now
		}
		in.Timeline = append(in.Timeline, meta.TimelineEntry{At: now, Kind: "assign", Text: "assigned to " + firstNonEmpty(in.Assignee, "nobody"), Actor: actor})
	}
	if b.Severity != nil && *b.Severity >= 1 && *b.Severity <= 5 {
		in.Severity, in.SeverityOverride = *b.Severity, *b.Severity // scoring no longer changes it
		in.Timeline = append(in.Timeline, meta.TimelineEntry{At: now, Kind: "severity", Text: "severity set to " + schema.SeverityName(in.Severity), Actor: actor})
	}
	if b.Title != nil && strings.TrimSpace(*b.Title) != "" {
		in.Title = strings.TrimSpace(*b.Title)
	}
	if b.Resolution != nil {
		in.Resolution = *b.Resolution
	}
	if err := s.Meta.PutIncident(r.Context(), in); err != nil {
		return err
	}
	s.audit(r, rc, in.TenantID, "update", "incident", in.ID, in.Status)
	writeJSON(w, 200, in)
	return nil
}

func (s *Server) commentIncident(w http.ResponseWriter, r *http.Request, rc *reqCtx) error {
	in, err := s.Meta.GetIncident(r.Context(), rc.MS, r.PathValue("id"))
	if err != nil {
		return err
	}
	var b struct {
		Text string `json:"text"`
	}
	if err := decode(r, &b); err != nil {
		return err
	}
	b.Text = strings.TrimSpace(b.Text)
	if b.Text == "" || len(b.Text) > 10000 {
		return errf(400, "comment must be 1-10000 characters")
	}
	if len(in.Comments) >= 1000 {
		return errf(400, "too many comments")
	}
	now := time.Now().UTC()
	c := meta.Comment{ID: schema.NewID(), Author: firstNonEmpty(rc.P.Email, rc.P.Name), Text: b.Text, At: now}
	in.Comments = append(in.Comments, c)
	in.Timeline = append(in.Timeline, meta.TimelineEntry{At: now, Kind: "comment", Text: truncate(b.Text, 140), Actor: c.Author})
	if err := s.Meta.PutIncident(r.Context(), in); err != nil {
		return err
	}
	s.audit(r, rc, in.TenantID, "comment", "incident", in.ID, "")
	writeJSON(w, 201, c)
	return nil
}

func truncate(s string, n int) string {
	if len(s) > n {
		return s[:n] + "…"
	}
	return s
}
