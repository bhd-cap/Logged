package server

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/bhd-cap/logged/internal/auth"
	"github.com/bhd-cap/logged/internal/detect"
	"github.com/bhd-cap/logged/internal/meta"
	"github.com/bhd-cap/logged/internal/query"
)

// Allowlist: known-good addresses and ranges whose events don't raise
// Logged's detections (see detect.Allowlist). Only staff who can edit
// detection rules can change it; entries for every client need staff
// with access to every client.

const maxAllowEntries = 10000

type allowBody struct {
	Value     *string   `json:"value"`
	Name      *string   `json:"name"`
	Reason    *string   `json:"reason"`
	Side      *string   `json:"side"`
	Rules     *[]string `json:"rules"`
	ExpiresAt *string   `json:"expires_at"` // RFC 3339 or YYYY-MM-DD; "" clears
}

// ReloadAllowlist loads the allowlist into the detection engine.
func (s *Server) ReloadAllowlist(ctx context.Context) error {
	es, err := s.Meta.ListAllowEntries(ctx, meta.AllScope)
	if err != nil {
		return err
	}
	s.Engine.SetAllowlist(detect.NewAllowlist(es, time.Now()))
	return nil
}

// FlushAllowHits saves how many detections each entry suppressed.
func (s *Server) FlushAllowHits(ctx context.Context) {
	for id, h := range s.Engine.TakeAllowHits() {
		if err := s.Meta.AddAllowHits(ctx, id, h.Count, h.Last); err != nil && !errors.Is(err, meta.ErrNotFound) {
			slog.Warn("allowlist hits not saved", "entry", id, "err", err)
		}
	}
}

// everyClient reports staff who may change entries that apply to every client.
func everyClient(p *auth.Principal) bool { return p.IsProvider() && len(p.TenantAccess) == 0 }

// GET /api/v1/tenants/{tenant}/allowlist
func (s *Server) listAllow(w http.ResponseWriter, r *http.Request, rc *reqCtx) error {
	s.FlushAllowHits(r.Context()) // fresh counts
	es, err := s.Meta.ListAllowEntries(r.Context(), rc.MS)
	if err != nil {
		return err
	}
	now := time.Now()
	expired := r.URL.Query().Get("include_expired") != ""
	out := make([]meta.AllowEntry, 0, len(es))
	for _, e := range es {
		if expired || e.ExpiresAt.IsZero() || e.ExpiresAt.After(now) {
			out = append(out, e)
		}
	}
	writeJSON(w, 200, map[string]any{"entries": out, "choices": detect.AllowRuleChoices, "can_edit_all_clients": everyClient(rc.P)})
	return nil
}

// POST /api/v1/tenants/{tenant}/allowlist ("all" = for every client)
func (s *Server) createAllow(w http.ResponseWriter, r *http.Request, rc *reqCtx) error {
	var b allowBody
	if err := decode(r, &b); err != nil {
		return err
	}
	tenant := rc.Tenant
	if tenant == "all" {
		if !everyClient(rc.P) {
			return errf(403, "only staff with access to every client can add entries for every client")
		}
		tenant = ""
	} else if _, err := s.Meta.GetTenant(r.Context(), meta.AllScope, tenant); err != nil {
		return errf(400, "unknown client")
	}
	if b.Value == nil {
		return errf(400, "give an address or range")
	}
	e := &meta.AllowEntry{TenantID: tenant, CreatedBy: rc.P.Email}
	value, err := allowValue(*b.Value)
	if err != nil {
		return err
	}
	e.Value = value
	if err := s.applyAllow(e, b); err != nil {
		return err
	}
	e.ID = meta.AllowID(tenant, value)
	if _, err := s.Meta.GetAllowEntry(r.Context(), meta.AllScope, e.ID); err == nil {
		return errf(409, "%s is already on the allowlist for %s; edit that entry", value, map[bool]string{true: "every client", false: "this client"}[tenant == ""])
	}
	if n, err := s.Meta.Docs.Count(r.Context(), meta.AllScope, meta.KAllowlist, meta.ListQuery{}); err == nil && n >= maxAllowEntries {
		return errf(400, "the allowlist is full (%d entries); remove old ones first", maxAllowEntries)
	}
	if err := s.Meta.PutAllowEntry(r.Context(), e); err != nil {
		return err
	}
	if err := s.ReloadAllowlist(r.Context()); err != nil {
		return err
	}
	s.audit(r, rc, tenant, "create", "allowlist", e.ID, allowSummary(e))
	writeJSON(w, 201, e)
	return nil
}

// PATCH /api/v1/tenants/{tenant}/allowlist/{id}
func (s *Server) updateAllow(w http.ResponseWriter, r *http.Request, rc *reqCtx) error {
	e, err := s.allowEntryFor(r, rc)
	if err != nil {
		return err
	}
	var b allowBody
	if err := decode(r, &b); err != nil {
		return err
	}
	if b.Value != nil {
		if v, err := allowValue(*b.Value); err != nil || v != e.Value {
			return errf(400, "the address can't change; delete this entry and add a new one")
		}
	}
	if err := s.applyAllow(e, b); err != nil {
		return err
	}
	if err := s.Meta.PutAllowEntry(r.Context(), e); err != nil {
		return err
	}
	if err := s.ReloadAllowlist(r.Context()); err != nil {
		return err
	}
	s.audit(r, rc, e.TenantID, "update", "allowlist", e.ID, allowSummary(e))
	writeJSON(w, 200, e)
	return nil
}

// DELETE /api/v1/tenants/{tenant}/allowlist/{id}
func (s *Server) deleteAllow(w http.ResponseWriter, r *http.Request, rc *reqCtx) error {
	e, err := s.allowEntryFor(r, rc)
	if err != nil {
		return err
	}
	if err := s.Meta.DeleteAllowEntry(r.Context(), meta.AllScope, e.ID); err != nil {
		return err
	}
	if err := s.ReloadAllowlist(r.Context()); err != nil {
		return err
	}
	s.audit(r, rc, e.TenantID, "delete", "allowlist", e.ID, allowSummary(e))
	writeJSON(w, 200, map[string]string{"deleted": e.ID})
	return nil
}

// allowEntryFor loads the entry in the path, checking the caller may change it.
func (s *Server) allowEntryFor(r *http.Request, rc *reqCtx) (*meta.AllowEntry, error) {
	e, err := s.Meta.GetAllowEntry(r.Context(), rc.MS, r.PathValue("id"))
	if err != nil {
		return nil, err
	}
	if e.TenantID == "" && !everyClient(rc.P) {
		return nil, errf(403, "only staff with access to every client can change entries for every client")
	}
	if rc.Tenant != "all" && e.TenantID != "" && e.TenantID != rc.Tenant {
		return nil, meta.ErrNotFound
	}
	return e, nil
}

func allowValue(v string) (string, error) {
	value, p, ok := detect.ParseAllowValue(v)
	if !ok {
		return "", errf(400, "%q isn't an IP address or range (10.0.0.5, 10.0.9.0/24)", strings.TrimSpace(v))
	}
	if p.Addr().IsUnspecified() || (p.Addr().Is4() && p.Bits() < 8) || (p.Addr().Is6() && p.Bits() < 32) {
		return "", errf(400, "%s is too broad: allow at most a /8 (IPv4) or a /32 (IPv6)", value)
	}
	return value, nil
}

// applyAllow validates and applies the editable fields.
func (s *Server) applyAllow(e *meta.AllowEntry, b allowBody) error {
	if b.Name != nil {
		e.Name = strings.TrimSpace(*b.Name)
	}
	if e.Name == "" || len(e.Name) > 100 {
		return errf(400, "give the entry a name of up to 100 characters (what it is, e.g. Qualys scanner)")
	}
	if b.Reason != nil {
		e.Reason = strings.TrimSpace(*b.Reason)
	}
	if len(e.Reason) > 500 {
		return errf(400, "reason: at most 500 characters")
	}
	if b.Side != nil {
		e.Side = strings.ToLower(strings.TrimSpace(*b.Side))
	}
	switch e.Side {
	case "":
		e.Side = meta.AllowEither
	case meta.AllowEither, meta.AllowSource, meta.AllowDestination:
	default:
		return errf(400, "side must be either, source or destination")
	}
	if b.Rules != nil {
		rules := *b.Rules
		if len(rules) > 50 {
			return errf(400, "at most 50 detections per entry")
		}
		known := map[string]bool{}
		for id := range detect.AllowRuleChoices {
			known[id] = true
		}
		for _, rl := range s.Engine.Rules() {
			known[rl.ID] = true
		}
		seen := map[string]bool{}
		var out []string
		for _, id := range rules {
			id = strings.TrimSpace(id)
			if id == "" || seen[id] {
				continue
			}
			if !known[id] {
				return errf(400, "unknown detection %q", id)
			}
			seen[id] = true
			out = append(out, id)
		}
		sort.Strings(out)
		e.Rules = out
	}
	if b.ExpiresAt != nil {
		v := strings.TrimSpace(*b.ExpiresAt)
		switch {
		case v == "":
			e.ExpiresAt = time.Time{}
		default:
			t, err := time.Parse(time.RFC3339, v)
			if err != nil {
				d, derr := time.Parse("2006-01-02", v)
				if derr != nil {
					return errf(400, "expires_at: use a date (2027-03-31) or an RFC 3339 time")
				}
				t = d.Add(24*time.Hour - time.Second) // the end of that day, UTC
			}
			if !t.After(time.Now()) {
				return errf(400, "expires_at must be in the future")
			}
			e.ExpiresAt = t.UTC()
		}
	}
	return nil
}

func allowSummary(e *meta.AllowEntry) string {
	what := "every detection"
	if len(e.Rules) > 0 {
		what = strings.Join(e.Rules, ", ")
	}
	s := fmt.Sprintf("%s (%s), %s side, %s", e.Value, e.Name, e.Side, what)
	if !e.ExpiresAt.IsZero() {
		s += ", until " + e.ExpiresAt.Format("2006-01-02")
	}
	return s
}

// allowExclusion is a filter for the events the allowlist suppresses for a
// rule in a scope (for backtests), and how many entries went into it.
func (s *Server) allowExclusion(ruleID string, rc *reqCtx) (*query.Node, int) {
	al := s.Engine.Allowlist()
	if al.Len() == 0 {
		return nil, 0
	}
	es, err := s.Meta.ListAllowEntries(context.Background(), rc.MS)
	if err != nil {
		return nil, 0
	}
	now := time.Now()
	var ors []*query.Node
	for _, e := range es {
		if len(ors) == 200 {
			break
		}
		if !e.ExpiresAt.IsZero() && !e.ExpiresAt.After(now) {
			continue
		}
		if len(e.Rules) > 0 && !contains(e.Rules, ruleID) {
			continue
		}
		_, p, ok := detect.ParseAllowValue(e.Value)
		if !ok {
			continue
		}
		var sides []*query.Node
		for _, f := range []struct{ field, side string }{{"src_ip", meta.AllowSource}, {"dst_ip", meta.AllowDestination}} {
			if e.Side == meta.AllowEither || e.Side == "" || e.Side == f.side {
				if n, err := query.NewCmp(f.field, query.CmpCIDR, p.String()); err == nil {
					sides = append(sides, n)
				}
			}
		}
		n := query.Or(sides...)
		if e.TenantID != "" {
			t, err := query.NewCmp("tenant_id", query.CmpEq, e.TenantID)
			if err != nil {
				continue
			}
			n = query.And(t, n)
		}
		ors = append(ors, n)
	}
	if len(ors) == 0 {
		return nil, 0
	}
	return query.Or(ors...), len(ors)
}
