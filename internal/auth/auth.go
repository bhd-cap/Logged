// Package auth handles identity (Microsoft Entra ID OIDC, local break-glass,
// API keys), sessions and role-based authorization.
package auth

import (
	"github.com/bhd-cap/logged/internal/meta"
	"github.com/bhd-cap/logged/internal/store"
)

// Perm is a permission.
type Perm string

// Permissions.
const (
	PermDashboards   Perm = "dashboards:read"
	PermEventsRead   Perm = "events:read"
	PermAlertsRead   Perm = "alerts:read"
	PermTriage       Perm = "alerts:write" // alert/incident status, assignment, comments
	PermRulesRead    Perm = "rules:read"
	PermRulesWrite   Perm = "rules:write"
	PermSourcesRead  Perm = "sources:read"
	PermSourcesWrite Perm = "sources:write" // collectors and connectors
	PermTenantsRead  Perm = "tenants:read"
	PermTenantsWrite Perm = "tenants:write"
	PermUsersRead    Perm = "users:read"
	PermUsersWrite   Perm = "users:write"
	PermKeysWrite    Perm = "apikeys:write"
	PermIntelWrite   Perm = "intel:write"
	PermAuditRead    Perm = "audit:read"
	PermRetention    Perm = "retention:write"
	PermNotifyWrite  Perm = "notifications:write"
	PermUsageRead    Perm = "usage:read"
	PermIngest       Perm = "ingest:write"
	PermVulnWrite    Perm = "vulns:write"
	PermOneVision    Perm = "onevision:read"
	PermPlatform     Perm = "platform:write" // platform settings (email gateway, threat-intel feeds)
)

var read = []Perm{PermDashboards, PermEventsRead, PermAlertsRead, PermRulesRead, PermSourcesRead, PermTenantsRead, PermUsersRead, PermAuditRead, PermUsageRead, PermOneVision}

func set(groups ...[]Perm) map[Perm]bool {
	m := map[Perm]bool{}
	for _, g := range groups {
		for _, p := range g {
			m[p] = true
		}
	}
	return m
}

// RolePerms maps roles to permissions.
var RolePerms = map[string]map[Perm]bool{
	meta.RoleMSSPAdmin: set(read, []Perm{PermTriage, PermRulesWrite, PermSourcesWrite, PermTenantsWrite, PermUsersWrite, PermKeysWrite,
		PermIntelWrite, PermRetention, PermNotifyWrite, PermIngest, PermVulnWrite, PermPlatform}),
	meta.RoleMSSPAnalyst:   set(read, []Perm{PermTriage, PermRulesWrite, PermIntelWrite, PermVulnWrite}),
	meta.RoleMSSPViewer:    set(read),
	meta.RoleTenantAdmin:   set([]Perm{PermDashboards, PermEventsRead, PermAlertsRead, PermTriage, PermRulesRead, PermSourcesRead, PermUsersRead, PermUsersWrite, PermKeysWrite, PermAuditRead, PermNotifyWrite, PermOneVision, PermUsageRead}),
	meta.RoleTenantAnalyst: set([]Perm{PermDashboards, PermEventsRead, PermAlertsRead, PermTriage, PermRulesRead, PermSourcesRead, PermOneVision}),
	meta.RoleTenantViewer:  set([]Perm{PermDashboards, PermAlertsRead, PermOneVision}),
}

// ScopePerms maps API key scopes to permissions (intersected with the key's tenant level).
var ScopePerms = map[string][]Perm{
	meta.ScopeRead:      {PermDashboards, PermEventsRead, PermAlertsRead, PermRulesRead, PermSourcesRead, PermTenantsRead, PermUsageRead},
	meta.ScopeWrite:     {PermTriage, PermIntelWrite, PermVulnWrite},
	meta.ScopeIngest:    {PermIngest},
	meta.ScopeOneVision: {PermOneVision, PermDashboards, PermAlertsRead, PermTenantsRead},
	meta.ScopeAdmin:     {PermRulesWrite, PermSourcesWrite, PermNotifyWrite, PermUsersRead, PermAuditRead},
}

// Principal is an authenticated caller.
type Principal struct {
	Kind         string   `json:"kind"` // user, apikey, collector
	ID           string   `json:"id"`
	Email        string   `json:"email,omitempty"`
	Name         string   `json:"name,omitempty"`
	Role         string   `json:"role,omitempty"`
	TenantID     string   `json:"tenant_id"` // "" = provider staff / provider key
	TenantAccess []string `json:"tenant_access,omitempty"`
	Scopes       []string `json:"scopes,omitempty"`
	perms        map[Perm]bool
}

// NewUserPrincipal builds a principal for a user.
func NewUserPrincipal(u *meta.User) *Principal {
	return &Principal{Kind: "user", ID: u.ID, Email: u.Email, Name: u.Name, Role: u.Role, TenantID: u.TenantID,
		TenantAccess: u.TenantAccess, perms: RolePerms[u.Role]}
}

// NewKeyPrincipal builds a principal for an API key.
func NewKeyPrincipal(k *meta.APIKey) *Principal {
	perms := map[Perm]bool{}
	for _, s := range k.Scopes {
		for _, p := range ScopePerms[s] {
			perms[p] = true
		}
	}
	if k.TenantID != "" { // tenant keys can never manage provider objects
		delete(perms, PermTenantsWrite)
		delete(perms, PermRulesWrite)
		delete(perms, PermSourcesWrite)
	}
	return &Principal{Kind: "apikey", ID: k.ID, Name: k.Name, TenantID: k.TenantID, Scopes: k.Scopes, perms: perms}
}

// IsProvider reports whether the caller is provider staff or a provider-wide key.
func (p *Principal) IsProvider() bool { return p.TenantID == "" }

// Has checks a permission.
func (p *Principal) Has(perm Perm) bool { return p != nil && p.perms[perm] }

// Perms lists granted permissions.
func (p *Principal) Perms() []Perm {
	var out []Perm
	for k, v := range p.perms {
		if v {
			out = append(out, k)
		}
	}
	return out
}

// CanAccessTenant reports whether the caller may see a tenant's data.
func (p *Principal) CanAccessTenant(id string) bool {
	if p == nil || id == "" {
		return false
	}
	if p.TenantID != "" {
		return p.TenantID == id
	}
	if len(p.TenantAccess) == 0 {
		return true
	}
	for _, t := range p.TenantAccess {
		if t == id {
			return true
		}
	}
	return false
}

// Scopes resolves a tenant path parameter ("all" or an id) into store/meta scopes.
// allTenants is the full tenant list (used to honour TenantAccess restrictions).
func (p *Principal) Resolve(tenantParam string, allTenants []string) (meta.Scope, store.Scope, bool) {
	if tenantParam == "all" || tenantParam == "*" {
		if !p.IsProvider() {
			return meta.Scope{}, store.Scope{}, false
		}
		if len(p.TenantAccess) == 0 {
			return meta.Scope{All: true}, store.Scope{AllTenants: true}, true
		}
		return meta.Scope{Tenants: p.TenantAccess, IncludeGlobal: true}, store.Scope{Tenants: p.TenantAccess}, true
	}
	if !p.CanAccessTenant(tenantParam) {
		return meta.Scope{}, store.Scope{}, false
	}
	return meta.Scope{Tenants: []string{tenantParam}, IncludeGlobal: true}, store.Scope{Tenants: []string{tenantParam}}, true
}

// RoleFromAppRoles maps Entra app role values onto Logged roles (highest wins).
// Provider roles are honoured only for staff of the provider directory.
func RoleFromAppRoles(roles []string, provider bool) string {
	rank := map[string]int{}
	order := []string{meta.RoleTenantViewer, meta.RoleTenantAnalyst, meta.RoleTenantAdmin, meta.RoleMSSPViewer, meta.RoleMSSPAnalyst, meta.RoleMSSPAdmin}
	for i, r := range order {
		rank[r] = i
	}
	names := map[string]string{
		"logged.mssp.admin": meta.RoleMSSPAdmin, "logged.mssp.analyst": meta.RoleMSSPAnalyst, "logged.mssp.viewer": meta.RoleMSSPViewer,
		"logged.tenant.admin": meta.RoleTenantAdmin, "logged.tenant.analyst": meta.RoleTenantAnalyst, "logged.tenant.viewer": meta.RoleTenantViewer,
	}
	best := ""
	for _, r := range roles {
		m := names[lower(r)]
		if m == "" || meta.IsMSSPRole(m) != provider {
			continue
		}
		if best == "" || rank[m] > rank[best] {
			best = m
		}
	}
	return best
}

func lower(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + 32
		}
	}
	return string(b)
}
