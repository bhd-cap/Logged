package correlate

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/bhd-cap/logged/internal/meta"
)

// Points for privileged directory accounts in an incident: an attack that
// reaches a domain or global admin can take over the whole client.
const (
	privPoints = 10
	privStale  = 90 * 24 * time.Hour
)

// IdentityIndex answers "which of these users are privileged?" from the
// synced directories (Entra ID, Active Directory), cached per tenant.
type IdentityIndex struct {
	Meta *meta.Meta
	TTL  time.Duration

	mu      sync.Mutex
	tenants map[string]*tenantIdents
}

type tenantIdents struct {
	built time.Time
	by    map[string]*meta.Identity // lowercased upn, email, sam, domain\sam
}

// NewIdentityIndex caches each tenant's accounts for ten minutes; a sync invalidates it.
func NewIdentityIndex(m *meta.Meta) *IdentityIndex {
	return &IdentityIndex{Meta: m, TTL: 10 * time.Minute, tenants: map[string]*tenantIdents{}}
}

// Invalidate drops a tenant's cache after a directory sync.
func (x *IdentityIndex) Invalidate(tenant string) {
	x.mu.Lock()
	delete(x.tenants, tenant)
	x.mu.Unlock()
}

func (x *IdentityIndex) load(ctx context.Context, tenant string) (*tenantIdents, error) {
	x.mu.Lock()
	t := x.tenants[tenant]
	x.mu.Unlock()
	if t != nil && time.Since(t.built) < x.TTL {
		return t, nil
	}
	ids, err := x.Meta.ListIdentities(ctx, meta.Scope{Tenants: []string{tenant}}, meta.IdentityFilter{})
	if err != nil {
		return nil, err
	}
	t = &tenantIdents{built: time.Now(), by: map[string]*meta.Identity{}}
	for i := range ids {
		id := &ids[i]
		for _, k := range []string{id.UPN, id.Email, id.SAM} {
			if k = strings.ToLower(strings.TrimSpace(k)); k != "" {
				t.by[k] = id
			}
		}
		if id.SAM != "" && id.Directory != "" {
			netbios := strings.SplitN(id.Directory, ".", 2)[0]
			t.by[strings.ToLower(netbios+`\`+id.SAM)] = id
		}
		if at := strings.IndexByte(id.UPN, '@'); at > 0 && id.SAM == "" {
			t.by[strings.ToLower(id.UPN[:at])] = id // Entra accounts seen by their short name
		}
	}
	x.mu.Lock()
	x.tenants[tenant] = t
	x.mu.Unlock()
	return t, nil
}

// lookup finds the account behind a user name as logs write it:
// jdoe, CORP\jdoe, jdoe@corp.example.com.
func (t *tenantIdents) lookup(u string) *meta.Identity {
	u = strings.ToLower(strings.TrimSpace(u))
	if id := t.by[u]; id != nil {
		return id
	}
	if i := strings.LastIndexByte(u, '\\'); i >= 0 {
		if id := t.by[u[i+1:]]; id != nil {
			return id
		}
	}
	return nil
}

// Privileged returns the privileged accounts among an incident's users.
func (x *IdentityIndex) Privileged(ctx context.Context, tenant string, ents map[string][]string) ([]meta.PrivilegedUser, error) {
	if len(ents["user"]) == 0 {
		return nil, nil
	}
	t, err := x.load(ctx, tenant)
	if err != nil || len(t.by) == 0 {
		return nil, err
	}
	var out []meta.PrivilegedUser
	seen := map[*meta.Identity]bool{}
	for _, u := range ents["user"] {
		id := t.lookup(u)
		if id == nil || !id.Privileged || seen[id] {
			continue
		}
		seen[id] = true
		p := meta.PrivilegedUser{User: firstNonEmpty(id.UPN, id.SAM, u), Via: id.PrivilegedVia, Source: id.Source, Off: !id.Enabled}
		if !id.LastLogon.IsZero() && time.Since(id.LastLogon) > privStale {
			p.Stale = true
		}
		out = append(out, p)
		if len(out) == 10 {
			break
		}
	}
	return out, nil
}

func privPointsOf(p []meta.PrivilegedUser) int {
	if len(p) == 0 {
		return 0
	}
	return privPoints
}

// privSentence explains the privileged accounts to an analyst.
func privSentence(p []meta.PrivilegedUser) string {
	if len(p) == 0 {
		return ""
	}
	var parts []string
	for i, u := range p {
		if i == 3 {
			parts = append(parts, fmt.Sprintf("and %d more", len(p)-3))
			break
		}
		s := u.User
		if len(u.Via) > 0 {
			s += " (" + strings.Join(u.Via[:min(2, len(u.Via))], ", ") + ")"
		}
		switch {
		case u.Off:
			s += ", disabled in the directory"
		case u.Stale:
			s += ", unused for 90+ days"
		}
		parts = append(parts, s)
	}
	return "Privileged accounts involved: " + strings.Join(parts, "; ") + "."
}

func firstNonEmpty(v ...string) string {
	for _, s := range v {
		if s != "" {
			return s
		}
	}
	return ""
}

// RefreshIdentities re-scores open incidents after a directory sync, so a
// user who just became (or stopped being) an admin is reflected.
func (c *Correlator) RefreshIdentities(ctx context.Context, tenant string) (int, error) {
	if c.Idents == nil {
		return 0, nil
	}
	c.Idents.Invalidate(tenant)
	c.mu.Lock()
	defer c.mu.Unlock()
	open, err := c.Meta.ListIncidents(ctx, meta.TenantScope(tenant), meta.IncidentFilter{
		Status: []string{meta.IncidentOpen, meta.IncidentInvestigating, meta.IncidentContained}, Limit: 1000})
	if err != nil {
		return 0, err
	}
	changed := 0
	for i := range open {
		in := &open[i]
		pu, err := c.Idents.Privileged(ctx, tenant, in.Entities)
		if err != nil {
			return changed, err
		}
		if samePriv(in.Privileged, pu) {
			continue
		}
		prevSev, prevPts := in.Severity, privPointsOf(in.Privileged)
		in.Privileged = pu
		rescore(in, nil, baseSeverity(in))
		text := "No privileged accounts in this incident any more, according to the latest directory sync."
		if len(pu) > 0 {
			text = fmt.Sprintf("%s Score %+d.", privSentence(pu), privPointsOf(pu)-prevPts)
		}
		in.Timeline = append(in.Timeline, meta.TimelineEntry{At: time.Now().UTC(), Kind: "identity", Text: text})
		if err := c.Meta.PutIncident(ctx, in); err != nil {
			return changed, err
		}
		changed++
		if in.Severity > prevSev {
			c.emit(Notice{Kind: EvIncidentUpdated, Incident: in})
		}
	}
	return changed, nil
}

func samePriv(a, b []meta.PrivilegedUser) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i].User != b[i].User || a[i].Off != b[i].Off || a[i].Stale != b[i].Stale || strings.Join(a[i].Via, ",") != strings.Join(b[i].Via, ",") {
			return false
		}
	}
	return true
}
