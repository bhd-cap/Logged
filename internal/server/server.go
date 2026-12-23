// Package server is the multi-tenant cloud API and dashboard host.
package server

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/bhd-cap/logged/internal/ai"
	"github.com/bhd-cap/logged/internal/enrich"
	"github.com/bhd-cap/logged/internal/intelfeed"
	"github.com/bhd-cap/logged/internal/mailer"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"runtime/debug"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/bhd-cap/logged/internal/auth"
	"github.com/bhd-cap/logged/internal/connectors"
	"github.com/bhd-cap/logged/internal/correlate"
	"github.com/bhd-cap/logged/internal/detect"
	"github.com/bhd-cap/logged/internal/ingest"
	"github.com/bhd-cap/logged/internal/meta"
	"github.com/bhd-cap/logged/internal/notify"
	"github.com/bhd-cap/logged/internal/query"
	"github.com/bhd-cap/logged/internal/store"
	"github.com/bhd-cap/logged/internal/webui"
)

// Config holds server settings.
type Config struct {
	PublicURL            string
	SecureCookies        bool
	LocalLogin           bool
	Demo                 bool
	MinRetentionDays     int // contractual floor for client tenants (default 365)
	DefaultRetentionDays int // default for new tenants (default 395 = 13 months)
	MaxRetentionDays     int
	RulesDir             string
	TrustProxy           bool // take client IPs from X-Forwarded-For (its last entry)
	// ClientIPHeader takes client IPs from a header the proxy in front sets,
	// e.g. CF-Connecting-IP behind Cloudflare. It wins over TrustProxy.
	ClientIPHeader string
	MaxBodyBytes   int64
	// MetricsToken, when set, is required as "Authorization: Bearer <token>" on /metrics
	// (the output names every client tenant).
	MetricsToken string
	// DownloadsDir holds collector binaries served at /downloads/ (empty = disabled).
	DownloadsDir string
	// FrameAncestors are origins allowed to embed the dashboard (e.g. the OneVision
	// portal, "https://onevision.example.com"). Empty = same origin only.
	FrameAncestors []string
}

// Server wires the API.
type Server struct {
	Cfg        Config
	Meta       *meta.Meta
	Store      store.EventStore
	Pipe       *ingest.Pipeline
	Engine     *detect.Engine
	Corr       *correlate.Correlator
	Notify     *notify.Dispatcher
	Conns      *connectors.Scheduler
	Sessions   *auth.Sessions
	Entra      *auth.Entra
	Version    string
	Started    time.Time
	loginLimit *auth.Limiter
	// CVE matches scanner product versions to CVEs (nil = no lookups).
	CVE CVELookup
	// MailHook replaces delivery in tests.
	MailHook func(mailer.Config, mailer.Message) error
	// FeedFetch replaces threat-intel downloads (demo and tests).
	FeedFetch func(ctx context.Context, f intelfeed.Feed, key string) ([]intelfeed.Item, error)

	// AIHook replaces the AI provider (demo and tests).
	AIHook func(ai.Config) (ai.Provider, error)
	// DemoAI offers the demo assistant (provider "demo") until a real one is set up.
	DemoAI    bool
	aiClients sync.Map // config -> ai.Provider
	aiLimit   *auth.Limiter

	// GoogleIssuer overrides Google's OIDC issuer (tests).
	GoogleIssuer string

	entraClients sync.Map // settings -> *auth.Entra
	relay        *authRelay

	// IP details: OwnerHook replaces registry (RDAP) lookups, PublicNames
	// public reverse DNS and InternalNames the client's own DNS servers
	// (demo and tests).
	OwnerHook     func(ctx context.Context, ip string) (*enrich.Owner, error)
	PublicNames   func(ctx context.Context, ip string) []string
	InternalNames func(ctx context.Context, tenant string, ips []string) map[string][]string
	ipx           *ipEnricher

	ssoMu         sync.Mutex
	ssoClients    sync.Map // issuer|client|secret|scopes -> *auth.OIDC
	discoverLimit *auth.Limiter

	feedMu    sync.Mutex
	feedStage map[string]*stagedFeed // feed id -> latest pull, cached from settings
	feedPulls sync.Map               // feed id -> struct{} while a pull runs

	userCache sync.Map // id -> cachedUser
	mux       *http.ServeMux
}

type cachedUser struct {
	u  *meta.User
	at time.Time
}

// New builds the server and its routes.
func New(cfg Config, m *meta.Meta, st store.EventStore, pipe *ingest.Pipeline, eng *detect.Engine, corr *correlate.Correlator,
	nd *notify.Dispatcher, conns *connectors.Scheduler, sess *auth.Sessions, entra *auth.Entra, version string) *Server {
	if cfg.MinRetentionDays == 0 {
		cfg.MinRetentionDays = 365
	}
	if cfg.DefaultRetentionDays == 0 {
		cfg.DefaultRetentionDays = 395
	}
	if cfg.MaxRetentionDays == 0 {
		cfg.MaxRetentionDays = 3650
	}
	if cfg.MaxBodyBytes == 0 {
		cfg.MaxBodyBytes = 64 << 20
	}
	s := &Server{Cfg: cfg, Meta: m, Store: st, Pipe: pipe, Engine: eng, Corr: corr, Notify: nd, Conns: conns, Sessions: sess,
		Entra: entra, Version: version, Started: time.Now(), loginLimit: auth.NewLimiter(10, time.Minute), discoverLimit: auth.NewLimiter(30, time.Minute), aiLimit: auth.NewLimiter(20, time.Minute), relay: newAuthRelay(), ipx: newIPEnricher(),
		mux: http.NewServeMux()}
	if conns != nil {
		conns.Identities = s.onDirectorySync
	}
	s.routes()
	return s
}

// ServeHTTP implements http.Handler with recovery, security headers and access logging.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	sw := &statusWriter{ResponseWriter: w, status: 200}
	defer func() {
		if rec := recover(); rec != nil {
			slog.Error("panic", "path", r.URL.Path, "err", rec, "stack", string(debug.Stack()))
			writeErr(sw, http.StatusInternalServerError, "internal error")
		}
		if !strings.HasPrefix(r.URL.Path, "/assets/") && r.URL.Path != "/healthz" {
			slog.Debug("http", "method", r.Method, "path", r.URL.Path, "status", sw.status, "ms", time.Since(start).Milliseconds())
		}
	}()
	h := sw.Header()
	h.Set("X-Content-Type-Options", "nosniff")
	if len(s.Cfg.FrameAncestors) == 0 {
		h.Set("X-Frame-Options", "SAMEORIGIN")
	}
	h.Set("Referrer-Policy", "strict-origin-when-cross-origin")
	h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
	if s.Cfg.SecureCookies {
		h.Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
	}
	if !strings.HasPrefix(r.URL.Path, "/api/") {
		h.Set("Content-Security-Policy", "default-src 'self'; img-src 'self' data:; font-src 'self' data:; style-src 'self' 'unsafe-inline'; script-src 'self'; connect-src 'self'; frame-ancestors "+s.frameAncestors())
	}
	r.Body = http.MaxBytesReader(sw, r.Body, s.Cfg.MaxBodyBytes)
	s.mux.ServeHTTP(sw, r)
}

func (s *Server) frameAncestors() string {
	out := "'self'"
	for _, o := range s.Cfg.FrameAncestors {
		// only scheme://host[:port] (wildcard subdomain allowed); anything else could break out of the directive
		if o = strings.TrimSpace(o); o != "" && !strings.ContainsAny(o, " ;,'\"") && (strings.HasPrefix(o, "https://") || strings.HasPrefix(o, "http://")) {
			out += " " + o
		}
	}
	return out
}

type statusWriter struct {
	http.ResponseWriter
	status int
}

func (w *statusWriter) WriteHeader(code int) { w.status = code; w.ResponseWriter.WriteHeader(code) }
func (w *statusWriter) Flush() {
	if f, ok := w.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

// ---------------------------------------------------------------------------
// request context and handler adapters

type reqCtx struct {
	P      *auth.Principal
	Tenant string // path tenant ("all" for provider fleet views)
	MS     meta.Scope
	SS     store.Scope
}

type apiError struct {
	Status int
	Msg    string
}

func (e *apiError) Error() string { return e.Msg }

func errf(status int, format string, a ...any) error {
	return &apiError{Status: status, Msg: fmt.Sprintf(format, a...)}
}

var (
	errForbidden = &apiError{http.StatusForbidden, "forbidden"}
	errNotFound  = &apiError{http.StatusNotFound, "not found"}
)

type handlerFunc func(w http.ResponseWriter, r *http.Request, rc *reqCtx) error

// route registers an authenticated handler requiring perm; a {tenant} wildcard is scoped automatically.
func (s *Server) route(pattern string, perm auth.Perm, h handlerFunc) {
	s.mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
		p, viaCookie, err := s.authenticate(r)
		if err != nil || p == nil {
			writeErr(w, http.StatusUnauthorized, "authentication required")
			return
		}
		if viaCookie && !safeMethod(r.Method) && r.Header.Get("X-Requested-With") != "logged" {
			writeErr(w, http.StatusForbidden, "missing CSRF header")
			return
		}
		if perm != "" && !p.Has(perm) {
			writeErr(w, http.StatusForbidden, "forbidden: requires "+string(perm))
			return
		}
		rc := &reqCtx{P: p}
		if t := r.PathValue("tenant"); t != "" {
			ms, ss, ok := p.Resolve(t, nil)
			if !ok {
				writeErr(w, http.StatusForbidden, "no access to tenant")
				return
			}
			rc.Tenant, rc.MS, rc.SS = t, ms, ss
		} else if p.IsProvider() {
			rc.MS, rc.SS = meta.Scope{All: len(p.TenantAccess) == 0, Tenants: p.TenantAccess, IncludeGlobal: true}, store.Scope{AllTenants: len(p.TenantAccess) == 0, Tenants: p.TenantAccess}
		} else {
			rc.Tenant = p.TenantID
			rc.MS, rc.SS = meta.TenantScope(p.TenantID), store.Scope{Tenants: []string{p.TenantID}}
		}
		if err := h(w, r, rc); err != nil {
			var ae *apiError
			switch {
			case errors.As(err, &ae):
				writeErr(w, ae.Status, ae.Msg)
			case errors.Is(err, meta.ErrNotFound), errors.Is(err, store.ErrNotFound):
				writeErr(w, http.StatusNotFound, "not found")
			case errors.Is(err, ingest.ErrBackpressure):
				w.Header().Set("Retry-After", "5")
				writeErr(w, http.StatusServiceUnavailable, err.Error())
			default:
				var mbe *http.MaxBytesError
				if errors.As(err, &mbe) {
					writeErr(w, http.StatusRequestEntityTooLarge, "request body too large")
					return
				}
				slog.Error("api error", "path", r.URL.Path, "err", err)
				writeErr(w, http.StatusInternalServerError, "internal error")
			}
		}
	})
}

func safeMethod(m string) bool {
	return m == http.MethodGet || m == http.MethodHead || m == http.MethodOptions
}

// authenticate resolves API keys (Authorization: Bearer lgd_… or X-API-Key) and session cookies.
func (s *Server) authenticate(r *http.Request) (*auth.Principal, bool, error) {
	tok := ""
	if h := r.Header.Get("Authorization"); strings.HasPrefix(h, "Bearer ") {
		tok = strings.TrimSpace(h[7:])
	} else if k := r.Header.Get("X-API-Key"); k != "" {
		tok = strings.TrimSpace(k)
	}
	if strings.HasPrefix(tok, "lgd_") {
		k, err := s.Meta.VerifyAPIKey(r.Context(), tok)
		if err != nil {
			return nil, false, err
		}
		s.Meta.TouchAPIKey(r.Context(), k)
		return auth.NewKeyPrincipal(k), false, nil
	}
	c, err := r.Cookie(auth.SessionCookie)
	if err != nil {
		return nil, false, errors.New("no credentials")
	}
	uid, tv, err := s.Sessions.Verify(c.Value)
	if err != nil {
		return nil, false, err
	}
	u, err := s.cachedUser(r.Context(), uid)
	if err != nil || u.Disabled || u.TokenVersion != tv {
		return nil, false, errors.New("session revoked")
	}
	return auth.NewUserPrincipal(u), true, nil
}

func (s *Server) cachedUser(ctx context.Context, id string) (*meta.User, error) {
	if v, ok := s.userCache.Load(id); ok {
		cu := v.(cachedUser)
		if time.Since(cu.at) < 30*time.Second {
			return cu.u, nil
		}
	}
	u, err := s.Meta.GetUser(ctx, meta.AllScope, id)
	if err != nil {
		return nil, err
	}
	s.userCache.Store(id, cachedUser{u, time.Now()})
	return u, nil
}

func (s *Server) forgetUser(id string) { s.userCache.Delete(id) }

// ---------------------------------------------------------------------------
// helpers

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(v)
}

func writeErr(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

func decode(r *http.Request, v any) error {
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		if errors.Is(err, io.EOF) {
			return errf(400, "request body required")
		}
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			return err
		}
		return errf(400, "invalid JSON: %v", err)
	}
	return nil
}

// timeRange parses ?range=24h or ?from=&to= (default 24h, max 400 days).
func timeRange(r *http.Request, def time.Duration) (time.Time, time.Time, error) {
	now := time.Now().UTC()
	q := r.URL.Query()
	to := now
	if v := q.Get("to"); v != "" {
		t, ok := query.ParseTime(v, now)
		if !ok {
			return time.Time{}, time.Time{}, errf(400, "bad 'to'")
		}
		to = t
	}
	from := to.Add(-def)
	if v := q.Get("range"); v != "" {
		d, err := query.ParseDuration(v)
		if err != nil || d <= 0 {
			return time.Time{}, time.Time{}, errf(400, "bad 'range'")
		}
		from = to.Add(-d)
	}
	if v := q.Get("from"); v != "" {
		t, ok := query.ParseTime(v, now)
		if !ok {
			return time.Time{}, time.Time{}, errf(400, "bad 'from'")
		}
		from = t
	}
	if !from.Before(to) {
		return time.Time{}, time.Time{}, errf(400, "'from' must be before 'to'")
	}
	if to.Sub(from) > 400*24*time.Hour {
		from = to.Add(-400 * 24 * time.Hour)
	}
	return from, to, nil
}

func intParam(r *http.Request, name string, def, max int) int {
	v, err := strconv.Atoi(r.URL.Query().Get(name))
	if err != nil || v <= 0 {
		return def
	}
	if v > max {
		return max
	}
	return v
}

// clientIP is the address a request came from (sign-in limits, audit).
// Behind a reverse proxy every connection comes from the proxy, so:
//   - Cfg.ClientIPHeader names a header the proxy sets to the client's address,
//     replacing anything the client sent (CF-Connecting-IP behind Cloudflare);
//   - Cfg.TrustProxy alone takes the last X-Forwarded-For entry: the address
//     the proxy in front of the server saw. Earlier entries are whatever the
//     client sent and can't be trusted.
//
// Use either only when the server can't be reached except through the proxy.
func (s *Server) clientIP(r *http.Request) string {
	return clientIP(r, s.Cfg.ClientIPHeader, s.Cfg.TrustProxy)
}

func clientIP(r *http.Request, header string, trustProxy bool) string {
	if header != "" {
		if ip := parseIP(r.Header.Get(header)); ip != "" {
			return ip
		}
	}
	if trustProxy {
		if xff := r.Header.Values("X-Forwarded-For"); len(xff) > 0 {
			last := strings.Split(xff[len(xff)-1], ",")
			if ip := parseIP(last[len(last)-1]); ip != "" {
				return ip
			}
		} else if ip := parseIP(r.Header.Get("X-Real-IP")); ip != "" {
			return ip
		}
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

// parseIP returns the address in canonical form, or "" if s isn't one.
func parseIP(s string) string {
	a, err := netip.ParseAddr(strings.TrimSpace(s))
	if err != nil {
		return ""
	}
	return a.Unmap().String()
}

func (s *Server) audit(r *http.Request, rc *reqCtx, tenant, action, resource, id, detail string) {
	e := meta.AuditEntry{TenantID: tenant, Action: action, Resource: resource, ResourceID: id, Detail: detail, IP: s.clientIP(r)}
	if rc != nil && rc.P != nil {
		e.UserID, e.UserEmail = rc.P.ID, firstNonEmpty(rc.P.Email, "apikey:"+rc.P.Name)
	}
	if err := s.Meta.Audit(r.Context(), e); err != nil {
		slog.Warn("audit write failed", "err", err)
	}
}

func firstNonEmpty(v ...string) string {
	for _, s := range v {
		if s != "" {
			return s
		}
	}
	return ""
}

// tenantIDs lists all tenant ids visible in scope.
func (s *Server) tenantIDs(ctx context.Context, sc meta.Scope) ([]string, error) {
	ts, err := s.Meta.ListTenants(ctx, sc)
	if err != nil {
		return nil, err
	}
	ids := make([]string, 0, len(ts))
	for _, t := range ts {
		ids = append(ids, t.ID)
	}
	sort.Strings(ids)
	return ids, nil
}

// ---------------------------------------------------------------------------
// routes

func (s *Server) routes() {
	m := s.mux
	// health & metadata (unauthenticated)
	m.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) { writeJSON(w, 200, map[string]string{"status": "ok"}) })
	m.HandleFunc("GET /readyz", s.ready)
	m.HandleFunc("GET /metrics", s.metrics)
	m.HandleFunc("GET /downloads/{file}", s.download)
	m.HandleFunc("GET /api/v1/openapi.yaml", s.openapi)
	m.HandleFunc("GET /api/v1/auth/config", s.authConfig)

	// auth
	m.HandleFunc("GET /auth/login", s.loginEntra)
	m.HandleFunc("GET /auth/callback", s.callbackEntra)
	m.HandleFunc("POST /auth/local", s.loginLocal)
	m.HandleFunc("POST /auth/demo", s.loginDemo)
	m.HandleFunc("GET /auth/sso/login", s.loginSSO)
	m.HandleFunc("GET /auth/sso/callback", s.callbackSSO)
	m.HandleFunc("POST /auth/discover", s.discoverSignIn)
	m.HandleFunc("POST /api/v1/invites/lookup", s.lookupInvite)
	m.HandleFunc("POST /api/v1/invites/accept", s.acceptInvite)
	m.HandleFunc("POST /auth/logout", s.logout)
	s.route("GET /api/v1/me", "", s.me)

	// collector + push ingest (token auth inside)
	m.HandleFunc("POST /api/v1/ingest/collector", s.ingestCollector)
	m.HandleFunc("POST /api/v1/collectors/heartbeat", s.collectorHeartbeat)
	m.HandleFunc("POST /api/v1/collectors/scan-results", s.scanResults)
	m.HandleFunc("GET /api/v1/collectors/auth-wait", s.collectorAuthWait)
	m.HandleFunc("POST /api/v1/collectors/auth-result", s.collectorAuthResult)
	m.HandleFunc("POST /api/v1/collectors/dns-result", s.collectorAuthResult)
	m.HandleFunc("POST /api/v1/collectors/directory", s.collectorDirectory)
	s.route("POST /api/v1/ingest/events", auth.PermIngest, s.ingestEvents)
	s.route("POST /api/v1/tenants/{tenant}/ingest/events", auth.PermIngest, s.ingestEvents)
	s.route("POST /api/v1/tenants/{tenant}/ingest/webhook/{source}", auth.PermIngest, s.ingestWebhook)

	// fleet (provider)
	s.route("GET /api/v1/overview", auth.PermDashboards, s.overview)
	s.route("GET /api/v1/tenants", auth.PermDashboards, s.listTenants)
	s.route("POST /api/v1/tenants", auth.PermTenantsWrite, s.createTenant)
	s.route("GET /api/v1/tenants/{tenant}", auth.PermDashboards, s.getTenant)
	s.route("PATCH /api/v1/tenants/{tenant}", auth.PermTenantsWrite, s.updateTenant)
	s.route("DELETE /api/v1/tenants/{tenant}", auth.PermTenantsWrite, s.deleteTenant)
	s.route("PUT /api/v1/tenants/{tenant}/retention", auth.PermRetention, s.setRetention)

	// dashboards
	s.route("GET /api/v1/tenants/{tenant}/dashboard", auth.PermDashboards, s.dashboard)
	s.route("GET /api/v1/tenants/{tenant}/ndr", auth.PermDashboards, s.ndr)
	s.route("GET /api/v1/tenants/{tenant}/identity", auth.PermDashboards, s.identity)
	s.route("GET /api/v1/tenants/{tenant}/identities", auth.PermEventsRead, s.listIdentities)
	s.route("GET /api/v1/tenants/{tenant}/sources", auth.PermSourcesRead, s.sources)
	s.route("GET /api/v1/tenants/{tenant}/mitre", auth.PermAlertsRead, s.mitre)
	s.route("GET /api/v1/tenants/{tenant}/entities/{kind}/{value}", auth.PermEventsRead, s.entity)
	s.route("GET /api/v1/tenants/{tenant}/allowlist", auth.PermRulesRead, s.listAllow)
	s.route("POST /api/v1/tenants/{tenant}/allowlist", auth.PermRulesWrite, s.createAllow)
	s.route("PATCH /api/v1/tenants/{tenant}/allowlist/{id}", auth.PermRulesWrite, s.updateAllow)
	s.route("DELETE /api/v1/tenants/{tenant}/allowlist/{id}", auth.PermRulesWrite, s.deleteAllow)
	s.route("POST /api/v1/tenants/{tenant}/ip-details", auth.PermEventsRead, s.ipDetails)
	s.route("GET /api/v1/tenants/{tenant}/ip/{ip}", auth.PermEventsRead, s.ipDetail)

	// search
	s.route("POST /api/v1/tenants/{tenant}/search", auth.PermEventsRead, s.search)
	s.route("GET /api/v1/tenants/{tenant}/events/{id}", auth.PermEventsRead, s.getEvent)
	s.route("GET /api/v1/tenants/{tenant}/fields", auth.PermEventsRead, s.fields)
	s.route("GET /api/v1/tenants/{tenant}/fields/{field}", auth.PermEventsRead, s.fieldValues)
	s.route("GET /api/v1/tenants/{tenant}/saved-searches", auth.PermEventsRead, s.listSaved)
	s.route("POST /api/v1/tenants/{tenant}/saved-searches", auth.PermEventsRead, s.createSaved)
	s.route("DELETE /api/v1/tenants/{tenant}/saved-searches/{id}", auth.PermEventsRead, s.deleteSaved)

	// alerts & incidents
	s.route("GET /api/v1/tenants/{tenant}/alerts", auth.PermAlertsRead, s.listAlerts)
	s.route("GET /api/v1/tenants/{tenant}/alerts/{id}", auth.PermAlertsRead, s.getAlert)
	s.route("PATCH /api/v1/tenants/{tenant}/alerts/{id}", auth.PermTriage, s.patchAlert)
	s.route("GET /api/v1/tenants/{tenant}/incidents", auth.PermAlertsRead, s.listIncidents)
	s.route("GET /api/v1/tenants/{tenant}/incidents/{id}", auth.PermAlertsRead, s.getIncident)
	s.route("PATCH /api/v1/tenants/{tenant}/incidents/{id}", auth.PermTriage, s.patchIncident)
	s.route("POST /api/v1/tenants/{tenant}/incidents/{id}/comments", auth.PermTriage, s.commentIncident)

	// rules
	s.route("GET /api/v1/rules", auth.PermRulesRead, s.listRules)
	s.route("POST /api/v1/rules", auth.PermRulesWrite, s.createRule)
	s.route("POST /api/v1/rules/validate", auth.PermRulesRead, s.validateRule)
	s.route("GET /api/v1/rules/{id}", auth.PermRulesRead, s.getRule)
	s.route("PUT /api/v1/rules/{id}", auth.PermRulesWrite, s.updateRule)
	s.route("PATCH /api/v1/rules/{id}", auth.PermRulesWrite, s.toggleRule)
	s.route("DELETE /api/v1/rules/{id}", auth.PermRulesWrite, s.deleteRule)
	s.route("POST /api/v1/tenants/{tenant}/rules/{id}/backtest", auth.PermEventsRead, s.backtestRule)

	// sources
	s.route("GET /api/v1/collectors", auth.PermSourcesRead, s.listCollectors)
	s.route("GET /api/v1/tenants/{tenant}/collectors", auth.PermSourcesRead, s.listCollectors)
	s.route("POST /api/v1/tenants/{tenant}/collectors", auth.PermSourcesWrite, s.createCollector)
	s.route("PATCH /api/v1/tenants/{tenant}/collectors/{id}", auth.PermSourcesWrite, s.updateCollector)
	s.route("POST /api/v1/tenants/{tenant}/collectors/{id}/rotate", auth.PermSourcesWrite, s.rotateCollector)
	s.route("DELETE /api/v1/tenants/{tenant}/collectors/{id}", auth.PermSourcesWrite, s.deleteCollector)
	s.route("GET /api/v1/connector-types", auth.PermSourcesRead, s.connectorTypes)
	s.route("GET /api/v1/connectors", auth.PermSourcesRead, s.listConnectors)
	s.route("POST /api/v1/connectors", auth.PermSourcesWrite, s.createConnector)
	s.route("PATCH /api/v1/connectors/{id}", auth.PermSourcesWrite, s.updateConnector)
	s.route("DELETE /api/v1/connectors/{id}", auth.PermSourcesWrite, s.deleteConnector)
	s.route("POST /api/v1/connectors/{id}/run", auth.PermSourcesWrite, s.runConnector)

	// intel, notifications, users, keys, audit, usage, vulnerabilities
	s.route("GET /api/v1/intel", auth.PermRulesRead, s.listIntel)
	s.route("POST /api/v1/intel", auth.PermIntelWrite, s.addIntel)
	s.route("DELETE /api/v1/intel/{id}", auth.PermIntelWrite, s.deleteIntel)
	s.route("GET /api/v1/intel/feeds", auth.PermIntelWrite, s.listFeeds)
	s.route("POST /api/v1/intel/feeds", auth.PermPlatform, s.addCustomFeed)
	s.route("PUT /api/v1/intel/feeds/{id}", auth.PermPlatform, s.putFeed)
	s.route("DELETE /api/v1/intel/feeds/{id}", auth.PermPlatform, s.deleteFeed)
	s.route("POST /api/v1/intel/feeds/{id}/pull", auth.PermIntelWrite, s.pullFeedNow)
	s.route("PUT /api/v1/intel/feed-keys", auth.PermPlatform, s.putFeedKey)
	s.route("GET /api/v1/intel/threats", auth.PermIntelWrite, s.listThreats)
	s.route("GET /api/v1/intel/threats/indicators", auth.PermIntelWrite, s.threatIndicators)
	s.route("POST /api/v1/intel/apply", auth.PermIntelWrite, s.applyThreats)
	s.route("POST /api/v1/intel/withdraw", auth.PermIntelWrite, s.withdrawThreat)
	s.route("GET /api/v1/notifications", auth.PermNotifyWrite, s.listNotifications)
	s.route("POST /api/v1/notifications", auth.PermNotifyWrite, s.createNotification)
	s.route("DELETE /api/v1/notifications/{id}", auth.PermNotifyWrite, s.deleteNotification)
	s.route("POST /api/v1/notifications/{id}/test", auth.PermNotifyWrite, s.testNotification)
	s.route("GET /api/v1/users", auth.PermUsersRead, s.listUsers)
	s.route("POST /api/v1/users", auth.PermUsersWrite, s.createUser)
	s.route("PATCH /api/v1/users/{id}", auth.PermUsersWrite, s.updateUser)
	s.route("DELETE /api/v1/users/{id}", auth.PermUsersWrite, s.deleteUser)
	s.route("POST /api/v1/users/{id}/invite", auth.PermUsersWrite, s.resendInvite)
	s.route("GET /api/v1/settings/ai", auth.PermPlatform, s.getAISettings)
	s.route("PUT /api/v1/settings/ai", auth.PermPlatform, s.putAISettings)
	s.route("POST /api/v1/settings/ai/test", auth.PermPlatform, s.testAI)
	s.route("POST /api/v1/settings/ai/models", auth.PermPlatform, s.listAIModels)
	s.route("GET /api/v1/ai/status", "", s.aiStatus)
	s.route("POST /api/v1/tenants/{tenant}/incidents/{id}/ai-summary", auth.PermTriage, s.incidentAISummary)
	s.route("POST /api/v1/tenants/{tenant}/ai/query", auth.PermEventsRead, s.aiQuery)
	s.route("GET /api/v1/settings/entra", auth.PermPlatform, s.getEntraSettings)
	s.route("PUT /api/v1/settings/entra", auth.PermPlatform, s.putEntraSettings)
	s.route("GET /api/v1/settings/sso", auth.PermPlatform, s.getSSOSettings)
	s.route("PUT /api/v1/settings/sso/google", auth.PermPlatform, s.putGoogleApp)
	s.route("POST /api/v1/settings/sso/connections", auth.PermPlatform, s.createSSOConnection)
	s.route("PUT /api/v1/settings/sso/connections/{id}", auth.PermPlatform, s.updateSSOConnection)
	s.route("DELETE /api/v1/settings/sso/connections/{id}", auth.PermPlatform, s.deleteSSOConnection)
	s.route("GET /api/v1/sso/connections", auth.PermUsersRead, s.listSSOConnections)
	s.route("GET /api/v1/settings/email", auth.PermPlatform, s.getEmailSettings)
	s.route("PUT /api/v1/settings/email", auth.PermPlatform, s.putEmailSettings)
	s.route("POST /api/v1/settings/email/test", auth.PermPlatform, s.testEmail)
	s.route("GET /api/v1/api-keys", auth.PermKeysWrite, s.listKeys)
	s.route("POST /api/v1/api-keys", auth.PermKeysWrite, s.createKey)
	s.route("DELETE /api/v1/api-keys/{id}", auth.PermKeysWrite, s.deleteKey)
	s.route("GET /api/v1/audit", auth.PermAuditRead, s.listAudit)
	s.route("GET /api/v1/usage", auth.PermUsageRead, s.usage)
	s.route("GET /api/v1/system", auth.PermTenantsRead, s.system)
	s.route("GET /api/v1/tenants/{tenant}/vulnerabilities", auth.PermAlertsRead, s.listVulns)
	s.route("POST /api/v1/tenants/{tenant}/vulnerabilities", auth.PermVulnWrite, s.importVulns)
	s.route("PATCH /api/v1/tenants/{tenant}/vulnerabilities/{id}", auth.PermVulnWrite, s.patchVuln)
	s.route("GET /api/v1/tenants/{tenant}/scans", auth.PermAlertsRead, s.listScans)
	s.route("GET /api/v1/tenants/{tenant}/assets", auth.PermAlertsRead, s.listAssets)
	s.route("POST /api/v1/tenants/{tenant}/collectors/{id}/scan", auth.PermSourcesWrite, s.requestScan)

	// BlackHawk OneVision integration
	s.route("GET /api/v1/onevision/tenants", auth.PermOneVision, s.ovTenants)
	s.route("GET /api/v1/onevision/tenants/{tenant}/summary", auth.PermOneVision, s.ovSummary)
	s.route("GET /api/v1/onevision/tenants/{tenant}/incidents", auth.PermOneVision, s.ovIncidents)

	// dashboard SPA
	m.Handle("/", s.spa())
}

func (s *Server) spa() http.Handler {
	files := webui.FS()
	fileServer := http.FileServer(http.FS(files))
	_, missing := fs.Stat(files, "index.html")
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/api/") || strings.HasPrefix(r.URL.Path, "/auth/") {
			writeErr(w, http.StatusNotFound, "not found")
			return
		}
		if missing != nil {
			// Binary built without `make web`: the API works, the dashboard does not.
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte(`<!doctype html><title>Logged</title><body style="font:15px system-ui;background:#0b1019;color:#e5eaf1;padding:40px"><h1>The dashboard was not built into this binary</h1><p>The API is running. Build the web UI with <code>make web</code> (or use the server Docker image) and rebuild the server.</p></body>`))
			return
		}
		p := strings.TrimPrefix(path.Clean(r.URL.Path), "/")
		if p == "" {
			p = "index.html"
		}
		if _, err := fs.Stat(files, p); err != nil {
			// client-side route: serve the app shell
			r2 := r.Clone(r.Context())
			r2.URL.Path = "/"
			w.Header().Set("Cache-Control", "no-cache")
			fileServer.ServeHTTP(w, r2)
			return
		}
		if strings.HasPrefix(p, "assets/") {
			w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
		}
		fileServer.ServeHTTP(w, r)
	})
}

var downloadName = regexp.MustCompile(`^(logged-collector-linux-(amd64|arm64|arm)(\.sha256)?|install-collector\.sh)$`)

// download serves collector binaries (public: they hold no secrets; a collector
// only works with a token issued in the dashboard).
func (s *Server) download(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("file")
	if s.Cfg.DownloadsDir == "" || !downloadName.MatchString(name) {
		writeErr(w, http.StatusNotFound, "not found")
		return
	}
	p := filepath.Join(s.Cfg.DownloadsDir, name)
	if _, err := os.Stat(p); err != nil {
		writeErr(w, http.StatusNotFound, "not found")
		return
	}
	if strings.HasSuffix(name, ".sha256") || strings.HasSuffix(name, ".sh") {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	} else {
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Content-Disposition", `attachment; filename="`+name+`"`)
	}
	w.Header().Set("Cache-Control", "no-cache")
	http.ServeFile(w, r, p)
}

func (s *Server) ready(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()
	if err := s.Store.Ping(ctx); err != nil {
		writeJSON(w, 503, map[string]string{"status": "store unavailable"})
		return
	}
	if _, err := s.Meta.ListTenants(ctx, meta.Scope{Tenants: []string{"_probe"}}); err != nil {
		writeJSON(w, 503, map[string]string{"status": "metadata unavailable"})
		return
	}
	writeJSON(w, 200, map[string]string{"status": "ready"})
}

func (s *Server) metrics(w http.ResponseWriter, r *http.Request) {
	if s.Cfg.MetricsToken != "" && subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")), []byte("Bearer "+s.Cfg.MetricsToken)) != 1 {
		writeErr(w, http.StatusUnauthorized, "metrics token required")
		return
	}
	w.Header().Set("Content-Type", "text/plain; version=0.0.4")
	st := &s.Pipe.Stats
	qs, qd, qc := s.Pipe.QueueDepth()
	thr, seq := s.Engine.StateSize()
	fmt.Fprintf(w, "# TYPE logged_events_received_total counter\nlogged_events_received_total %d\n", st.Received.Load())
	fmt.Fprintf(w, "# TYPE logged_events_stored_total counter\nlogged_events_stored_total %d\n", st.Stored.Load())
	fmt.Fprintf(w, "# TYPE logged_events_dropped_total counter\nlogged_events_dropped_total %d\n", st.Dropped.Load())
	fmt.Fprintf(w, "# TYPE logged_store_errors_total counter\nlogged_store_errors_total %d\n", st.StoreErrors.Load())
	fmt.Fprintf(w, "# TYPE logged_detections_total counter\nlogged_detections_total %d\n", st.Detections.Load())
	fmt.Fprintf(w, "# TYPE logged_queue_depth gauge\nlogged_queue_depth{queue=\"store\"} %d\nlogged_queue_depth{queue=\"detect\"} %d\nlogged_queue_depth{queue=\"correlate\"} %d\n", qs, qd, qc)
	fmt.Fprintf(w, "# TYPE logged_detection_state gauge\nlogged_detection_state{kind=\"threshold\"} %d\nlogged_detection_state{kind=\"sequence\"} %d\n", thr, seq)
	fmt.Fprintf(w, "# TYPE logged_rules gauge\nlogged_rules %d\n", s.Engine.Stats.Rules.Load())
	fmt.Fprintf(w, "# TYPE logged_tenant_eps gauge\n")
	eps := s.Pipe.EPS()
	keys := make([]string, 0, len(eps))
	for k := range eps {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		fmt.Fprintf(w, "logged_tenant_eps{tenant=%q} %.2f\n", k, eps[k])
	}
	fmt.Fprintf(w, "# TYPE logged_uptime_seconds gauge\nlogged_uptime_seconds %d\n", int(time.Since(s.Started).Seconds()))
}
