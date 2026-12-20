package server

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/bhd-cap/logged/internal/auth"
	"github.com/bhd-cap/logged/internal/meta"
)

// Microsoft Entra ID: BlackHawk's multi-tenant app signs in staff (from
// BlackHawk's directory) and client users (from each client's directory,
// listed on the client), and reads client logs through Microsoft Graph once
// a client admin consents. It's set in Settings > Sign-in or, for headless
// installs, with LOGGED_ENTRA_* (the settings win).

type entraSetting struct {
	ClientID         string `json:"client_id"`
	SecretEnc        string `json:"secret_enc,omitempty"`
	ProviderTenantID string `json:"provider_tenant_id"`
}

var guidRe = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)

// entra returns the Entra client in use (nil = Microsoft sign-in is off).
func (s *Server) entra(ctx context.Context) *auth.Entra {
	var st entraSetting
	if err := s.Meta.GetSetting(ctx, "entra", &st); err == nil && st.ClientID != "" && st.SecretEnc != "" {
		key := st.ClientID + "|" + st.SecretEnc + "|" + st.ProviderTenantID
		if v, ok := s.entraClients.Load(key); ok {
			return v.(*auth.Entra)
		}
		secret, err := s.Meta.Crypter().Decrypt(st.SecretEnc)
		if err != nil {
			slog.Warn("entra: the saved client secret can't be read; save it again")
			return s.Entra
		}
		authority := ""
		if s.Entra != nil {
			authority = s.Entra.Cfg.Authority // keep a sovereign-cloud authority from the environment
		}
		e := auth.NewEntra(auth.EntraConfig{ClientID: st.ClientID, ClientSecret: string(secret), ProviderTenantID: strings.ToLower(st.ProviderTenantID),
			RedirectURL: strings.TrimRight(s.Cfg.PublicURL, "/") + "/auth/callback", Authority: authority})
		v, _ := s.entraClients.LoadOrStore(key, e)
		return v.(*auth.Entra)
	}
	if s.Entra != nil && s.Entra.Cfg.Enabled() {
		return s.Entra
	}
	return nil
}

// ApplyEntraDefaults gives the Entra connector BlackHawk's app as its default credentials.
func (s *Server) ApplyEntraDefaults(ctx context.Context) {
	if s.Conns == nil {
		return
	}
	if e := s.entra(ctx); e != nil {
		s.Conns.SetDefaults("entra_id", map[string]string{"client_id": e.Cfg.ClientID, "client_secret": e.Cfg.ClientSecret})
	}
}

// GET /settings/entra
func (s *Server) getEntraSettings(w http.ResponseWriter, r *http.Request, rc *reqCtx) error {
	var st entraSetting
	_ = s.Meta.GetSetting(r.Context(), "entra", &st)
	out := map[string]any{"redirect_uri": strings.TrimRight(s.Cfg.PublicURL, "/") + "/auth/callback", "source": ""}
	switch {
	case st.ClientID != "":
		out["source"], out["client_id"], out["secret_set"], out["provider_tenant_id"] = "settings", st.ClientID, st.SecretEnc != "", st.ProviderTenantID
	case s.Entra != nil && s.Entra.Cfg.Enabled():
		out["source"], out["client_id"], out["secret_set"], out["provider_tenant_id"] = "environment", s.Entra.Cfg.ClientID, true, s.Entra.Cfg.ProviderTenantID
	}
	// clients whose people sign in with Entra
	ts, _ := s.Meta.ListTenants(r.Context(), meta.AllScope)
	var clients []map[string]any
	for _, t := range ts {
		if len(t.EntraTenantIDs) > 0 {
			clients = append(clients, map[string]any{"id": t.ID, "name": t.Name, "directories": t.EntraTenantIDs, "allow_jit": t.AllowJIT, "domains": t.EmailDomains})
		}
	}
	out["clients"] = clients
	writeJSON(w, 200, out)
	return nil
}

// PUT /settings/entra {client_id, client_secret?, provider_tenant_id}; an empty client_id removes it.
func (s *Server) putEntraSettings(w http.ResponseWriter, r *http.Request, rc *reqCtx) error {
	var b struct {
		ClientID         string `json:"client_id"`
		ClientSecret     string `json:"client_secret"`
		ProviderTenantID string `json:"provider_tenant_id"`
	}
	if err := decode(r, &b); err != nil {
		return err
	}
	b.ClientID, b.ProviderTenantID = strings.TrimSpace(b.ClientID), strings.TrimSpace(b.ProviderTenantID)
	var cur entraSetting
	_ = s.Meta.GetSetting(r.Context(), "entra", &cur)
	st := entraSetting{}
	if b.ClientID != "" {
		if !guidRe.MatchString(b.ClientID) || !guidRe.MatchString(b.ProviderTenantID) {
			return errf(400, "the application (client) ID and BlackHawk's directory (tenant) ID are GUIDs, such as 3f2504e0-4f89-11d3-9a0c-0305e82c3301")
		}
		st = entraSetting{ClientID: b.ClientID, ProviderTenantID: strings.ToLower(b.ProviderTenantID), SecretEnc: cur.SecretEnc}
		if b.ClientSecret != "" {
			st.SecretEnc = s.Meta.Crypter().Encrypt([]byte(strings.TrimSpace(b.ClientSecret)))
		}
		if st.SecretEnc == "" || cur.ClientID != "" && cur.ClientID != b.ClientID && b.ClientSecret == "" {
			return errf(400, "the client secret is required")
		}
	}
	if err := s.Meta.PutSetting(r.Context(), "entra", st); err != nil {
		return err
	}
	s.ApplyEntraDefaults(r.Context())
	s.audit(r, rc, "", "update", "settings", "entra", fmt.Sprintf("client %s, BlackHawk directory %s", st.ClientID, st.ProviderTenantID))
	return s.getEntraSettings(w, r, rc)
}

// onDirectorySync stores a directory's accounts and re-scores open incidents.
func (s *Server) onDirectorySync(ctx context.Context, tenant, source, directory string, ids []meta.Identity) error {
	added, updated, removed, err := s.Meta.SyncIdentities(ctx, tenant, source, directory, ids)
	if err != nil {
		return err
	}
	priv := 0
	for _, i := range ids {
		if i.Privileged {
			priv++
		}
	}
	slog.Info("directory synced", "tenant", tenant, "source", source, "directory", directory, "accounts", len(ids), "privileged", priv,
		"added", added, "updated", updated, "removed", removed)
	if s.Corr != nil {
		if n, err := s.Corr.RefreshIdentities(ctx, tenant); err == nil && n > 0 {
			slog.Info("incidents re-scored for privileged accounts", "tenant", tenant, "incidents", n)
		}
	}
	return nil
}

// GET /tenants/{tenant}/identities?privileged=1&q=&limit= — directory accounts from Entra ID and Active Directory.
func (s *Server) listIdentities(w http.ResponseWriter, r *http.Request, rc *reqCtx) error {
	all, err := s.Meta.ListIdentities(r.Context(), rc.MS, meta.IdentityFilter{})
	if err != nil {
		return err
	}
	q := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("q")))
	onlyPriv := r.URL.Query().Get("privileged") == "1"
	limit := intParam(r, "limit", 200, 5000)
	stale := time.Now().Add(-90 * 24 * time.Hour)
	sum := map[string]int{"accounts": 0, "privileged": 0, "disabled": 0, "privileged_stale": 0, "privileged_disabled": 0}
	dirs := map[string]map[string]any{}
	var out []meta.Identity
	for _, i := range all {
		sum["accounts"]++
		if !i.Enabled {
			sum["disabled"]++
		}
		if i.Privileged {
			sum["privileged"]++
			if !i.Enabled {
				sum["privileged_disabled"]++
			} else if !i.LastLogon.IsZero() && i.LastLogon.Before(stale) {
				sum["privileged_stale"]++
			}
		}
		k := i.Source + "|" + i.Directory
		if dirs[k] == nil {
			dirs[k] = map[string]any{"source": i.Source, "directory": i.Directory, "tenant_id": i.TenantID, "accounts": 0, "synced_at": i.SyncedAt}
		}
		dirs[k]["accounts"] = dirs[k]["accounts"].(int) + 1
		if onlyPriv && !i.Privileged {
			continue
		}
		if q != "" && !strings.Contains(strings.ToLower(i.UPN+" "+i.SAM+" "+i.DisplayName+" "+i.Email), q) {
			continue
		}
		out = append(out, i)
	}
	// privileged first, then by name
	slices.SortStableFunc(out, func(a, b meta.Identity) int {
		if a.Privileged != b.Privileged {
			if a.Privileged {
				return -1
			}
			return 1
		}
		return strings.Compare(strings.ToLower(firstNonEmpty(a.UPN, a.SAM)), strings.ToLower(firstNonEmpty(b.UPN, b.SAM)))
	})
	matched := len(out)
	if len(out) > limit {
		out = out[:limit]
	}
	directories := make([]map[string]any, 0, len(dirs))
	for _, d := range dirs {
		directories = append(directories, d)
	}
	writeJSON(w, 200, map[string]any{"identities": out, "matched": matched, "summary": sum, "directories": directories})
	return nil
}
