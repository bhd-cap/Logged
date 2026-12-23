package server

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/bhd-cap/logged/internal/detect"
	"github.com/bhd-cap/logged/internal/meta"
)

// SyncRules upserts built-in (and directory) rules into the metadata store,
// keeping each rule's enabled flag and per-tenant disables, then reloads the engine.
func (s *Server) SyncRules(ctx context.Context) error {
	src, err := detect.BuiltinSources()
	if err != nil {
		return err
	}
	if s.Cfg.RulesDir != "" {
		extra, err := detect.DirSources(s.Cfg.RulesDir)
		if err != nil {
			return err
		}
		for k, v := range extra {
			src[k] = v
		}
	}
	for id, yml := range src {
		cr, err := detect.Parse([]byte(yml))
		if err != nil {
			return err
		}
		existing, err := s.Meta.GetRule(ctx, meta.AllScope, id)
		if err != nil && !errors.Is(err, meta.ErrNotFound) {
			return err
		}
		r := &meta.Rule{ID: id, Enabled: true}
		if existing != nil {
			if !existing.BuiltIn {
				continue // a custom rule with the same id wins
			}
			r = existing
		}
		r.BuiltIn, r.Name, r.Description, r.Type, r.Severity = true, cr.Name, cr.Spec.Description, cr.Type, cr.Severity
		r.Tactics, r.Techniques, r.Source = cr.Tactics, cr.Techniques, yml
		if err := s.Meta.PutRule(ctx, r); err != nil {
			return err
		}
	}
	return s.ReloadRules(ctx)
}

// ReloadRules compiles enabled rules from the metadata store into the engine.
func (s *Server) ReloadRules(ctx context.Context) error {
	rs, err := s.Meta.ListRules(ctx, meta.AllScope)
	if err != nil {
		return err
	}
	var compiled []*detect.Rule
	for _, r := range rs {
		if !r.Enabled {
			continue
		}
		cr, err := detect.Parse([]byte(r.Source))
		if err != nil {
			slog.Warn("rule failed to compile; skipped", "id", r.ID, "err", err)
			continue
		}
		cr.ID, cr.TenantID = r.ID, r.TenantID
		for _, t := range r.DisabledTenants {
			cr.Disabled[t] = true
		}
		compiled = append(compiled, cr)
	}
	s.Engine.SetRules(compiled)
	return nil
}

// ReloadIntel loads indicators into the engine.
func (s *Server) ReloadIntel(ctx context.Context) error {
	inds, err := s.Meta.ListIndicators(ctx, meta.AllScope, 0)
	if err != nil {
		return err
	}
	s.Engine.SetIntel(detect.NewIntelSet(inds))
	return nil
}

func (s *Server) listRules(w http.ResponseWriter, r *http.Request, rc *reqCtx) error {
	rs, err := s.Meta.ListRules(r.Context(), rc.MS)
	if err != nil {
		return err
	}
	if !rc.P.IsProvider() { // tenants see rule metadata, not provider detection logic
		for i := range rs {
			rs[i].Source = ""
			rs[i].DisabledTenants = nil
		}
	}
	writeJSON(w, 200, map[string]any{"rules": rs})
	return nil
}

func (s *Server) getRule(w http.ResponseWriter, r *http.Request, rc *reqCtx) error {
	rl, err := s.Meta.GetRule(r.Context(), rc.MS, r.PathValue("id"))
	if err != nil {
		return err
	}
	if !rc.P.IsProvider() {
		rl.Source, rl.DisabledTenants = "", nil
	}
	writeJSON(w, 200, rl)
	return nil
}

type ruleBody struct {
	Source   string `json:"source"`
	TenantID string `json:"tenant_id"`
	Enabled  *bool  `json:"enabled"`
}

func (s *Server) compileBody(b ruleBody) (*detect.Rule, error) {
	if len(b.Source) > 64<<10 {
		return nil, errf(400, "rule too large")
	}
	cr, err := detect.Parse([]byte(b.Source))
	if err != nil {
		return nil, errf(400, "%v", err)
	}
	return cr, nil
}

func (s *Server) validateRule(w http.ResponseWriter, r *http.Request, rc *reqCtx) error {
	var b ruleBody
	if err := decode(r, &b); err != nil {
		return err
	}
	cr, err := s.compileBody(b)
	if err != nil {
		writeJSON(w, 200, map[string]any{"valid": false, "error": err.Error()})
		return nil
	}
	resp := map[string]any{"valid": true, "id": cr.ID, "name": cr.Name, "type": cr.Type, "severity": cr.Severity, "tactics": cr.Tactics, "techniques": cr.Techniques}
	if cr.Filter != nil {
		resp["query"] = cr.Filter.String()
	}
	writeJSON(w, 200, resp)
	return nil
}

func (s *Server) createRule(w http.ResponseWriter, r *http.Request, rc *reqCtx) error {
	var b ruleBody
	if err := decode(r, &b); err != nil {
		return err
	}
	cr, err := s.compileBody(b)
	if err != nil {
		return err
	}
	if _, err := s.Meta.GetRule(r.Context(), meta.AllScope, cr.ID); err == nil {
		return errf(409, "rule %q already exists", cr.ID)
	}
	if b.TenantID != "" {
		if _, err := s.Meta.GetTenant(r.Context(), meta.AllScope, b.TenantID); err != nil {
			return errf(400, "unknown tenant")
		}
	}
	rl := &meta.Rule{ID: cr.ID, TenantID: b.TenantID, Name: cr.Name, Description: cr.Spec.Description, Type: cr.Type, Severity: cr.Severity,
		Enabled: b.Enabled == nil || *b.Enabled, Tactics: cr.Tactics, Techniques: cr.Techniques, Source: b.Source, CreatedBy: rc.P.Email}
	if err := s.Meta.PutRule(r.Context(), rl); err != nil {
		return err
	}
	if err := s.ReloadRules(r.Context()); err != nil {
		return err
	}
	s.audit(r, rc, b.TenantID, "create", "rule", rl.ID, rl.Name)
	writeJSON(w, 201, rl)
	return nil
}

func (s *Server) updateRule(w http.ResponseWriter, r *http.Request, rc *reqCtx) error {
	rl, err := s.Meta.GetRule(r.Context(), meta.AllScope, r.PathValue("id"))
	if err != nil {
		return err
	}
	var b ruleBody
	if err := decode(r, &b); err != nil {
		return err
	}
	cr, err := s.compileBody(b)
	if err != nil {
		return err
	}
	if cr.ID != rl.ID {
		return errf(400, "rule id cannot change")
	}
	if rl.BuiltIn {
		// editing a built-in turns it into a custom copy so upgrades don't overwrite it
		rl.BuiltIn = false
	}
	rl.Name, rl.Description, rl.Type, rl.Severity, rl.Tactics, rl.Techniques, rl.Source = cr.Name, cr.Spec.Description, cr.Type, cr.Severity, cr.Tactics, cr.Techniques, b.Source
	if b.Enabled != nil {
		rl.Enabled = *b.Enabled
	}
	if err := s.Meta.PutRule(r.Context(), rl); err != nil {
		return err
	}
	if err := s.ReloadRules(r.Context()); err != nil {
		return err
	}
	s.audit(r, rc, rl.TenantID, "update", "rule", rl.ID, rl.Name)
	writeJSON(w, 200, rl)
	return nil
}

// PATCH /rules/{id} {enabled, disabled_tenants|disable_for|enable_for}
func (s *Server) toggleRule(w http.ResponseWriter, r *http.Request, rc *reqCtx) error {
	rl, err := s.Meta.GetRule(r.Context(), meta.AllScope, r.PathValue("id"))
	if err != nil {
		return err
	}
	var b struct {
		Enabled    *bool  `json:"enabled"`
		DisableFor string `json:"disable_for"`
		EnableFor  string `json:"enable_for"`
	}
	if err := decode(r, &b); err != nil {
		return err
	}
	if b.Enabled != nil {
		rl.Enabled = *b.Enabled
	}
	if b.DisableFor != "" && !contains(rl.DisabledTenants, b.DisableFor) {
		rl.DisabledTenants = append(rl.DisabledTenants, b.DisableFor)
	}
	if b.EnableFor != "" {
		var keep []string
		for _, t := range rl.DisabledTenants {
			if t != b.EnableFor {
				keep = append(keep, t)
			}
		}
		rl.DisabledTenants = keep
	}
	if err := s.Meta.PutRule(r.Context(), rl); err != nil {
		return err
	}
	if err := s.ReloadRules(r.Context()); err != nil {
		return err
	}
	s.audit(r, rc, rl.TenantID, "update", "rule", rl.ID, "enabled="+boolStr(rl.Enabled)+" disabled_tenants="+strings.Join(rl.DisabledTenants, ","))
	writeJSON(w, 200, rl)
	return nil
}

func boolStr(b bool) string {
	if b {
		return "true"
	}
	return "false"
}

func contains(s []string, v string) bool {
	for _, x := range s {
		if x == v {
			return true
		}
	}
	return false
}

func (s *Server) deleteRule(w http.ResponseWriter, r *http.Request, rc *reqCtx) error {
	rl, err := s.Meta.GetRule(r.Context(), meta.AllScope, r.PathValue("id"))
	if err != nil {
		return err
	}
	if rl.BuiltIn {
		return errf(400, "built-in rules can be disabled but not deleted")
	}
	if err := s.Meta.DeleteRule(r.Context(), meta.AllScope, rl.ID); err != nil {
		return err
	}
	_ = s.SyncRules(r.Context()) // restores the built-in version if a custom copy shadowed it
	s.audit(r, rc, rl.TenantID, "delete", "rule", rl.ID, rl.Name)
	writeJSON(w, 200, map[string]string{"status": "deleted"})
	return nil
}

// POST /tenants/{tenant}/rules/{id}/backtest?range=7d — run a rule's filter over stored events.
func (s *Server) backtestRule(w http.ResponseWriter, r *http.Request, rc *reqCtx) error {
	var cr *detect.Rule
	if r.ContentLength > 0 {
		var b ruleBody
		if err := decode(r, &b); err != nil {
			return err
		}
		c, err := s.compileBody(b)
		if err != nil {
			return err
		}
		cr = c
	} else {
		rl, err := s.Meta.GetRule(r.Context(), rc.MS, r.PathValue("id"))
		if err != nil {
			return err
		}
		c, err := detect.Parse([]byte(rl.Source))
		if err != nil {
			return errf(400, "%v", err)
		}
		cr = c
	}
	from, to, err := timeRange(r, 7*24*time.Hour)
	if err != nil {
		return err
	}
	ss := rc.SS
	ss.From, ss.To = from, to
	if cr.Type == "scheduled" {
		ds := detect.NewEngine()
		ds.SetRules([]*detect.Rule{cr})
		res := ds.RunScheduled(r.Context(), s.Store, to, true)
		var mine []detect.Detection
		for _, d := range res {
			if rc.P.CanAccessTenant(d.TenantID) {
				mine = append(mine, d)
			}
		}
		writeJSON(w, 200, map[string]any{"type": cr.Type, "detections": mine})
		return nil
	}
	// leave out what the allowlist suppresses, as live detection does
	excl, n := s.allowExclusion(cr.ID, rc)
	res, err := detect.Backtest(r.Context(), s.Store, cr, ss, intParam(r, "limit", 50, 500), excl)
	if err != nil {
		return err
	}
	writeJSON(w, 200, map[string]any{"type": cr.Type, "matches": res.Total, "events": res.Events, "query": cr.Filter.String(), "allowlist_entries": n,
		"note": "Backtest shows events matching the rule filter; thresholds/sequences are evaluated live."})
	return nil
}
