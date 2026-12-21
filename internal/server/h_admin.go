package server

import (
	"context"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/bhd-cap/logged/internal/auth"
	"github.com/bhd-cap/logged/internal/meta"
	"github.com/bhd-cap/logged/internal/store"
)

// ---------------------------------------------------------------------------
// tenants

type tenantBody struct {
	ID             *string            `json:"id"`
	Name           *string            `json:"name"`
	Status         *string            `json:"status"`
	Tier           *string            `json:"tier"`
	RetentionDays  *int               `json:"retention_days"`
	EntraTenantIDs *[]string          `json:"entra_tenant_ids"`
	EmailDomains   *[]string          `json:"email_domains"`
	Networks       *[]string          `json:"networks"`
	DNSServers     *[]string          `json:"dns_servers"`
	AllowJIT       *bool              `json:"allow_jit"`
	DefaultRole    *string            `json:"default_role"`
	ExternalRefs   *map[string]string `json:"external_refs"`
	Contact        *string            `json:"contact"`
	Notes          *string            `json:"notes"`
}

func (s *Server) applyTenant(t *meta.Tenant, b tenantBody) error {
	if b.Name != nil {
		t.Name = strings.TrimSpace(*b.Name)
	}
	if b.Status != nil {
		if *b.Status != "active" && *b.Status != "suspended" {
			return errf(400, "status must be active or suspended")
		}
		t.Status = *b.Status
	}
	if b.Tier != nil {
		t.Tier = *b.Tier
	}
	if b.RetentionDays != nil {
		if *b.RetentionDays < s.Cfg.MinRetentionDays || *b.RetentionDays > s.Cfg.MaxRetentionDays {
			return errf(400, "retention must be between %d and %d days", s.Cfg.MinRetentionDays, s.Cfg.MaxRetentionDays)
		}
		t.RetentionDays = *b.RetentionDays
	}
	if b.EntraTenantIDs != nil {
		if len(*b.EntraTenantIDs) > 20 {
			return errf(400, "too many directories")
		}
		var ids []string
		for _, id := range *b.EntraTenantIDs {
			id = strings.ToLower(strings.TrimSpace(id))
			if !isGUID(id) {
				return errf(400, "entra tenant id %q is not a GUID", id)
			}
			if ent := s.entra(context.Background()); ent != nil && strings.EqualFold(id, ent.Cfg.ProviderTenantID) {
				return errf(400, "the provider directory cannot be mapped to a client tenant")
			}
			ids = append(ids, id)
		}
		t.EntraTenantIDs = ids
	}
	if b.EmailDomains != nil {
		if len(*b.EmailDomains) > 50 {
			return errf(400, "too many domains")
		}
		t.EmailDomains = *b.EmailDomains
	}
	if b.DNSServers != nil {
		if len(*b.DNSServers) > 5 {
			return errf(400, "list up to five DNS servers")
		}
		var servers []string
		for _, d := range *b.DNSServers {
			d = strings.TrimSpace(d)
			if d == "" {
				continue
			}
			host := d
			if h, port, err := net.SplitHostPort(d); err == nil {
				if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
					return errf(400, "%q has a bad port", d)
				}
				host = h
			}
			if net.ParseIP(host) == nil {
				return errf(400, "%q isn't an IP address (with an optional :port)", d)
			}
			servers = append(servers, d)
		}
		t.DNSServers = servers
	}
	if b.Networks != nil {
		if len(*b.Networks) > 500 {
			return errf(400, "too many networks")
		}
		var nets []string
		for _, c := range *b.Networks {
			c = strings.TrimSpace(c)
			if c == "" {
				continue
			}
			probe := c
			if !strings.Contains(probe, "/") {
				if strings.Contains(probe, ":") {
					probe += "/128"
				} else {
					probe += "/32"
				}
			}
			if _, _, err := net.ParseCIDR(probe); err != nil {
				return errf(400, "network %q is not an IP or CIDR", c)
			}
			nets = append(nets, c)
		}
		t.Networks = nets
	}
	if b.AllowJIT != nil {
		t.AllowJIT = *b.AllowJIT
	}
	if b.DefaultRole != nil {
		if meta.IsMSSPRole(*b.DefaultRole) || !meta.ValidRoles[*b.DefaultRole] {
			return errf(400, "default_role must be a tenant role")
		}
		t.DefaultRole = *b.DefaultRole
	}
	if b.ExternalRefs != nil {
		t.ExternalRefs = *b.ExternalRefs
	}
	if b.Contact != nil {
		t.Contact = *b.Contact
	}
	if b.Notes != nil {
		t.Notes = *b.Notes
	}
	if t.Name == "" {
		return errf(400, "name is required")
	}
	return nil
}

func isGUID(s string) bool {
	if len(s) != 36 {
		return false
	}
	for i, c := range s {
		switch i {
		case 8, 13, 18, 23:
			if c != '-' {
				return false
			}
		default:
			if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
				return false
			}
		}
	}
	return true
}

func (s *Server) listTenants(w http.ResponseWriter, r *http.Request, rc *reqCtx) error {
	ts, err := s.Meta.ListTenants(r.Context(), rc.MS)
	if err != nil {
		return err
	}
	writeJSON(w, 200, map[string]any{"tenants": ts})
	return nil
}

func (s *Server) createTenant(w http.ResponseWriter, r *http.Request, rc *reqCtx) error {
	if !rc.P.IsProvider() {
		return errForbidden
	}
	var b tenantBody
	if err := decode(r, &b); err != nil {
		return err
	}
	t := &meta.Tenant{RetentionDays: s.Cfg.DefaultRetentionDays, Status: "active"}
	if err := s.applyTenant(t, b); err != nil {
		return err
	}
	if b.ID != nil && *b.ID != "" {
		t.ID = strings.ToLower(*b.ID)
	} else {
		t.ID = meta.Slugify(t.Name)
	}
	if _, err := s.Meta.GetTenant(r.Context(), meta.AllScope, t.ID); err == nil {
		return errf(409, "tenant %q already exists", t.ID)
	}
	if err := s.Meta.PutTenant(r.Context(), t); err != nil {
		return errf(400, "%v", err)
	}
	s.Pipe.RefreshTenants(r.Context())
	s.audit(r, rc, t.ID, "create", "tenant", t.ID, t.Name)
	writeJSON(w, 201, t)
	return nil
}

func (s *Server) getTenant(w http.ResponseWriter, r *http.Request, rc *reqCtx) error {
	t, err := s.Meta.GetTenant(r.Context(), rc.MS, rc.Tenant)
	if err != nil {
		return err
	}
	writeJSON(w, 200, t)
	return nil
}

func (s *Server) updateTenant(w http.ResponseWriter, r *http.Request, rc *reqCtx) error {
	if !rc.P.IsProvider() {
		return errForbidden
	}
	t, err := s.Meta.GetTenant(r.Context(), rc.MS, rc.Tenant)
	if err != nil {
		return err
	}
	var b tenantBody
	if err := decode(r, &b); err != nil {
		return err
	}
	b.ID = nil
	if b.RetentionDays != nil && !rc.P.Has(auth.PermRetention) {
		return errForbidden
	}
	oldRet := t.RetentionDays
	if err := s.applyTenant(t, b); err != nil {
		return err
	}
	if err := s.Meta.PutTenant(r.Context(), t); err != nil {
		return err
	}
	if t.RetentionDays != oldRet {
		if err := s.Store.SetRetention(r.Context(), t.ID, t.RetentionDays); err != nil {
			return err
		}
	}
	s.Pipe.RefreshTenants(r.Context())
	s.audit(r, rc, t.ID, "update", "tenant", t.ID, "")
	writeJSON(w, 200, t)
	return nil
}

func (s *Server) deleteTenant(w http.ResponseWriter, r *http.Request, rc *reqCtx) error {
	if !rc.P.IsProvider() || rc.Tenant == "all" {
		return errForbidden
	}
	if r.URL.Query().Get("confirm") != rc.Tenant {
		return errf(400, "pass ?confirm=<tenant id> to delete a tenant and all of its data")
	}
	if err := s.Store.DeleteTenant(r.Context(), rc.Tenant); err != nil {
		return err
	}
	if err := s.Meta.DeleteTenant(r.Context(), rc.Tenant); err != nil {
		return err
	}
	s.Pipe.RefreshTenants(r.Context())
	s.audit(r, rc, "", "delete", "tenant", rc.Tenant, "")
	writeJSON(w, 200, map[string]string{"status": "deleted"})
	return nil
}

func (s *Server) setRetention(w http.ResponseWriter, r *http.Request, rc *reqCtx) error {
	var b struct {
		Days int `json:"days"`
	}
	if err := decode(r, &b); err != nil {
		return err
	}
	t, err := s.Meta.GetTenant(r.Context(), rc.MS, rc.Tenant)
	if err != nil {
		return err
	}
	if b.Days < s.Cfg.MinRetentionDays || b.Days > s.Cfg.MaxRetentionDays {
		return errf(400, "retention must be between %d and %d days", s.Cfg.MinRetentionDays, s.Cfg.MaxRetentionDays)
	}
	t.RetentionDays = b.Days
	if err := s.Meta.PutTenant(r.Context(), t); err != nil {
		return err
	}
	if err := s.Store.SetRetention(r.Context(), t.ID, b.Days); err != nil {
		return err
	}
	s.Pipe.RefreshTenants(r.Context())
	s.audit(r, rc, t.ID, "update", "retention", t.ID, strconv.Itoa(b.Days)+" days")
	writeJSON(w, 200, t)
	return nil
}

// ---------------------------------------------------------------------------
// users

type userBody struct {
	Email        *string   `json:"email"`
	Name         *string   `json:"name"`
	Role         *string   `json:"role"`
	TenantID     *string   `json:"tenant_id"`
	TenantAccess *[]string `json:"tenant_access"`
	Disabled     *bool     `json:"disabled"`
	Password     *string   `json:"password"`
	Invite       *bool     `json:"invite"`  // create: email an invitation (default true)
	SignIn       *string   `json:"sign_in"` // create: entra or local (default: entra when available)
}

// canManageRole enforces that tenant admins only manage their own tenant's users and never provider roles.
func canManageRole(p *auth.Principal, role, tenant string) bool {
	if p.IsProvider() {
		return p.Role == meta.RoleMSSPAdmin || p.Kind == "apikey"
	}
	return !meta.IsMSSPRole(role) && tenant == p.TenantID
}

func (s *Server) listUsers(w http.ResponseWriter, r *http.Request, rc *reqCtx) error {
	sc := rc.MS
	if t := r.URL.Query().Get("tenant"); t != "" && rc.P.IsProvider() {
		sc = meta.Scope{Tenants: []string{t}}
	}
	us, err := s.Meta.ListUsers(r.Context(), sc)
	if err != nil {
		return err
	}
	out := make([]meta.UserView, 0, len(us))
	for _, u := range us {
		out = append(out, u.View())
	}
	writeJSON(w, 200, map[string]any{"users": out})
	return nil
}

func (s *Server) createUser(w http.ResponseWriter, r *http.Request, rc *reqCtx) error {
	var b userBody
	if err := decode(r, &b); err != nil {
		return err
	}
	u := &meta.User{Source: "invited"}
	if b.Email == nil || !validEmail(strings.TrimSpace(*b.Email)) {
		return errf(400, "a valid email address is required")
	}
	u.Email = strings.ToLower(strings.TrimSpace(*b.Email))
	if _, err := s.Meta.UserByEmail(r.Context(), u.Email); err == nil {
		return errf(409, "a user with this email already exists")
	}
	invite := b.Invite == nil || *b.Invite
	if b.Password != nil && *b.Password != "" {
		invite = false // an admin-set password (break-glass accounts)
		if !(rc.P.IsProvider() && rc.P.Role == meta.RoleMSSPAdmin) {
			return errf(403, "only BlackHawk admins can set a password directly; invite the user instead")
		}
		if msg := passwordProblem(*b.Password, u.Email); msg != "" {
			return errf(400, "%s", msg)
		}
	}
	if err := s.applyUser(r, rc, u, b); err != nil {
		return err
	}
	if err := s.Meta.PutUser(r.Context(), u); err != nil {
		return errf(400, "%v", err)
	}
	s.audit(r, rc, u.TenantID, "create", "user", u.ID, u.Email+" "+u.Role)
	out := map[string]any{"user": u.View()}
	if invite {
		signIn := ""
		if b.SignIn != nil {
			signIn = *b.SignIn
		}
		res, err := s.issueInvite(r.Context(), rc, u, signIn)
		if err != nil {
			_ = s.Meta.DeleteUser(r.Context(), meta.AllScope, u.ID) // don't leave a half-created user behind
			return err
		}
		s.audit(r, rc, u.TenantID, "invite", "user", u.ID, u.Email)
		out["user"], out["invite"] = u.View(), res
	}
	writeJSON(w, 201, out)
	return nil
}

func (s *Server) applyUser(r *http.Request, rc *reqCtx, u *meta.User, b userBody) error {
	if b.Name != nil {
		u.Name = *b.Name
	}
	if b.TenantID != nil {
		u.TenantID = *b.TenantID
	}
	if !rc.P.IsProvider() {
		u.TenantID = rc.P.TenantID
	}
	if b.Role != nil {
		u.Role = *b.Role
	}
	if b.TenantAccess != nil {
		u.TenantAccess = *b.TenantAccess
	}
	if b.Disabled != nil {
		u.Disabled = *b.Disabled
		u.TokenVersion++
	}
	if !meta.ValidRoles[u.Role] {
		return errf(400, "invalid role")
	}
	if !canManageRole(rc.P, u.Role, u.TenantID) {
		return errForbidden
	}
	if u.TenantID != "" {
		if _, err := s.Meta.GetTenant(r.Context(), meta.AllScope, u.TenantID); err != nil {
			return errf(400, "unknown tenant")
		}
	}
	if b.Password != nil && *b.Password != "" {
		if !s.Cfg.LocalLogin {
			return errf(400, "local sign-in is disabled")
		}
		h, err := HashPassword(*b.Password)
		if err != nil {
			return err
		}
		u.PasswordHash = h
		u.TokenVersion++
	}
	return nil
}

func (s *Server) updateUser(w http.ResponseWriter, r *http.Request, rc *reqCtx) error {
	u, err := s.Meta.GetUser(r.Context(), rc.MS, r.PathValue("id"))
	if err != nil {
		return err
	}
	if !canManageRole(rc.P, u.Role, u.TenantID) {
		return errForbidden
	}
	var b userBody
	if err := decode(r, &b); err != nil {
		return err
	}
	b.Email = nil
	if err := s.applyUser(r, rc, u, b); err != nil {
		return err
	}
	if err := s.Meta.PutUser(r.Context(), u); err != nil {
		return errf(400, "%v", err)
	}
	s.forgetUser(u.ID)
	s.audit(r, rc, u.TenantID, "update", "user", u.ID, u.Email+" "+u.Role)
	writeJSON(w, 200, u.View())
	return nil
}

func (s *Server) deleteUser(w http.ResponseWriter, r *http.Request, rc *reqCtx) error {
	u, err := s.Meta.GetUser(r.Context(), rc.MS, r.PathValue("id"))
	if err != nil {
		return err
	}
	if !canManageRole(rc.P, u.Role, u.TenantID) || u.ID == rc.P.ID {
		return errForbidden
	}
	if err := s.Meta.DeleteUser(r.Context(), meta.AllScope, u.ID); err != nil {
		return err
	}
	s.forgetUser(u.ID)
	s.audit(r, rc, u.TenantID, "delete", "user", u.ID, u.Email)
	writeJSON(w, 200, map[string]string{"status": "deleted"})
	return nil
}

// ---------------------------------------------------------------------------
// API keys

func (s *Server) listKeys(w http.ResponseWriter, r *http.Request, rc *reqCtx) error {
	ks, err := s.Meta.ListAPIKeys(r.Context(), rc.MS)
	if err != nil {
		return err
	}
	out := make([]meta.APIKey, 0, len(ks))
	for _, k := range ks {
		out = append(out, k.Public())
	}
	writeJSON(w, 200, map[string]any{"api_keys": out})
	return nil
}

func (s *Server) createKey(w http.ResponseWriter, r *http.Request, rc *reqCtx) error {
	var b struct {
		Name     string   `json:"name"`
		TenantID string   `json:"tenant_id"`
		Scopes   []string `json:"scopes"`
		TTLDays  int      `json:"ttl_days"`
	}
	if err := decode(r, &b); err != nil {
		return err
	}
	if b.Name == "" || len(b.Scopes) == 0 || len(b.Scopes) > 10 {
		return errf(400, "name and scopes are required")
	}
	for _, sc := range b.Scopes {
		if _, ok := auth.ScopePerms[sc]; !ok {
			return errf(400, "unknown scope %q", sc)
		}
		if sc == meta.ScopeAdmin && !(rc.P.IsProvider() && rc.P.Role == meta.RoleMSSPAdmin) {
			return errf(403, "only provider admins can issue admin keys")
		}
	}
	if !rc.P.IsProvider() {
		b.TenantID = rc.P.TenantID
	} else if b.TenantID != "" {
		if _, err := s.Meta.GetTenant(r.Context(), meta.AllScope, b.TenantID); err != nil {
			return errf(400, "unknown tenant")
		}
	}
	if rc.P.Kind == "apikey" {
		return errf(403, "API keys cannot mint API keys")
	}
	tok, k, err := s.Meta.CreateAPIKey(r.Context(), b.TenantID, b.Name, b.Scopes, rc.P.ID, time.Duration(b.TTLDays)*24*time.Hour)
	if err != nil {
		return err
	}
	s.audit(r, rc, b.TenantID, "create", "api_key", k.ID, b.Name+" "+strings.Join(b.Scopes, ","))
	writeJSON(w, 201, map[string]any{"api_key": k.Public(), "token": tok, "note": "Store this token now; it cannot be shown again."})
	return nil
}

func (s *Server) deleteKey(w http.ResponseWriter, r *http.Request, rc *reqCtx) error {
	if err := s.Meta.DeleteAPIKey(r.Context(), rc.MS, r.PathValue("id")); err != nil {
		return err
	}
	s.audit(r, rc, rc.Tenant, "delete", "api_key", r.PathValue("id"), "")
	writeJSON(w, 200, map[string]string{"status": "revoked"})
	return nil
}

// ---------------------------------------------------------------------------
// audit, usage, system

func (s *Server) listAudit(w http.ResponseWriter, r *http.Request, rc *reqCtx) error {
	from, _, err := timeRange(r, 7*24*time.Hour)
	if err != nil {
		return err
	}
	sc := rc.MS
	if !rc.P.IsProvider() {
		sc = meta.Scope{Tenants: []string{rc.P.TenantID}}
	}
	es, err := s.Meta.ListAudit(r.Context(), sc, from, intParam(r, "limit", 200, 1000))
	if err != nil {
		return err
	}
	writeJSON(w, 200, map[string]any{"entries": es})
	return nil
}

func (s *Server) usage(w http.ResponseWriter, r *http.Request, rc *reqCtx) error {
	from, to, err := timeRange(r, 30*24*time.Hour)
	if err != nil {
		return err
	}
	ss := rc.SS
	ss.From, ss.To = from, to
	if t := r.URL.Query().Get("tenant"); t != "" {
		if !rc.P.CanAccessTenant(t) {
			return errForbidden
		}
		ss = store.Scope{Tenants: []string{t}, From: from, To: to}
	}
	rows, err := s.Store.Usage(r.Context(), ss)
	if err != nil {
		return err
	}
	type tot struct {
		TenantID string            `json:"tenant_id"`
		Events   uint64            `json:"events"`
		Bytes    uint64            `json:"bytes"`
		BySource map[string]uint64 `json:"by_source"`
		AvgEPD   float64           `json:"avg_events_per_day"`
		AvgGBPD  float64           `json:"avg_gb_per_day"`
	}
	totals := map[string]*tot{}
	days := to.Sub(from).Hours() / 24
	for _, u := range rows {
		t := totals[u.TenantID]
		if t == nil {
			t = &tot{TenantID: u.TenantID, BySource: map[string]uint64{}}
			totals[u.TenantID] = t
		}
		t.Events += u.Events
		t.Bytes += u.Bytes
		t.BySource[u.SourceType] += u.Events
	}
	list := make([]*tot, 0, len(totals))
	for _, t := range totals {
		t.AvgEPD = float64(t.Events) / maxf(days, 1)
		t.AvgGBPD = float64(t.Bytes) / maxf(days, 1) / 1e9
		list = append(list, t)
	}
	writeJSON(w, 200, map[string]any{"from": from, "to": to, "daily": rows, "totals": list})
	return nil
}

func maxf(a, b float64) float64 {
	if a > b {
		return a
	}
	return b
}

func (s *Server) system(w http.ResponseWriter, r *http.Request, rc *reqCtx) error {
	if !rc.P.IsProvider() {
		return errForbidden
	}
	st := &s.Pipe.Stats
	qs, qd, qc := s.Pipe.QueueDepth()
	thr, seq := s.Engine.StateSize()
	storeOK := s.Store.Ping(r.Context()) == nil
	writeJSON(w, 200, map[string]any{
		"version": s.Version, "uptime_sec": int(time.Since(s.Started).Seconds()), "demo": s.Cfg.Demo,
		"pipeline": map[string]any{"received": st.Received.Load(), "stored": st.Stored.Load(), "dropped": st.Dropped.Load(),
			"store_errors": st.StoreErrors.Load(), "detections": st.Detections.Load(), "alerts": st.Alerts.Load(),
			"queue": map[string]int{"store": qs, "detect": qd, "correlate": qc}},
		"engine": map[string]any{"rules": s.Engine.Stats.Rules.Load(), "events": s.Engine.Stats.Events.Load(), "detections": s.Engine.Stats.Detections.Load(),
			"threshold_state": thr, "sequence_state": seq, "intel_indicators": s.Engine.Intel().Len()},
		"store_ok": storeOK, "eps": s.Pipe.EPS(),
		"retention": map[string]int{"min_days": s.Cfg.MinRetentionDays, "default_days": s.Cfg.DefaultRetentionDays, "max_days": s.Cfg.MaxRetentionDays},
	})
	return nil
}
