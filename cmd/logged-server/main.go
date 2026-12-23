// Command logged-server runs the multi-tenant Logged cloud: API, dashboard,
// ingest pipeline, detection/correlation engine and cloud connectors.
//
// Configuration is via environment variables (see docs/DEPLOYMENT.md).
// Run `logged-server --demo` for a self-contained demo with synthetic data.
package main

import (
	"context"
	cryptotls "crypto/tls"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"runtime"
	"runtime/debug"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/bhd-cap/logged/internal/ai"
	"github.com/bhd-cap/logged/internal/auth"
	"github.com/bhd-cap/logged/internal/connectors"
	"github.com/bhd-cap/logged/internal/correlate"
	"github.com/bhd-cap/logged/internal/demo"
	"github.com/bhd-cap/logged/internal/detect"
	"github.com/bhd-cap/logged/internal/geo"
	"github.com/bhd-cap/logged/internal/ingest"
	"github.com/bhd-cap/logged/internal/meta"
	"github.com/bhd-cap/logged/internal/notify"
	"github.com/bhd-cap/logged/internal/parse"
	"github.com/bhd-cap/logged/internal/server"
	"github.com/bhd-cap/logged/internal/store"
	"github.com/bhd-cap/logged/internal/vulndb"
)

var version = "1.0.0-dev"

func env(k, def string) string {
	if v := strings.TrimSpace(os.Getenv(k)); v != "" {
		return v
	}
	return def
}

func envBool(k string, def bool) bool {
	v := strings.ToLower(env(k, ""))
	switch v {
	case "1", "true", "yes", "on":
		return true
	case "0", "false", "no", "off":
		return false
	}
	return def
}

func envInt(k string, def int) int {
	if n, err := strconv.Atoi(env(k, "")); err == nil {
		return n
	}
	return def
}

func main() {
	demoFlag := flag.Bool("demo", false, "run with in-memory stores and synthetic multi-tenant data")
	listen := flag.String("listen", "", "listen address (default $LOGGED_LISTEN or :8080)")
	showVersion := flag.Bool("version", false, "print version")
	healthcheck := flag.Bool("healthcheck", false, "probe the local /healthz endpoint and exit 0/1 (container health checks)")
	flag.Parse()
	if *showVersion {
		fmt.Println("logged-server", version)
		return
	}
	if *healthcheck {
		os.Exit(probe(firstNonEmpty(*listen, env("LOGGED_LISTEN", ":8080")), env("LOGGED_TLS_CERT", "") != ""))
	}
	level := slog.LevelInfo
	if env("LOGGED_LOG_LEVEL", "") == "debug" {
		level = slog.LevelDebug
	}
	slog.SetDefault(slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: level})))
	if err := run(*demoFlag || envBool("LOGGED_DEMO", false), firstNonEmpty(*listen, env("LOGGED_LISTEN", ":8080"))); err != nil {
		slog.Error("fatal", "err", err)
		os.Exit(1)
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

func run(demoMode bool, listen string) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	publicURL := strings.TrimRight(env("LOGGED_PUBLIC_URL", "http://localhost"+listen), "/")
	secret := env("LOGGED_SECRET", "")
	if secret == "" {
		if !demoMode {
			return errors.New("LOGGED_SECRET is required (32+ random characters; it signs sessions and encrypts connector secrets)")
		}
		secret = "demo-only-secret-do-not-use-in-production"
	}
	if len(secret) < 32 && !demoMode {
		return errors.New("LOGGED_SECRET must be at least 32 characters")
	}

	// Event store
	var st store.EventStore
	var mem *store.Memory
	if u := env("LOGGED_CLICKHOUSE_URL", ""); u != "" && !demoMode {
		ch, err := store.NewClickHouse(ctx, store.ClickHouseConfig{URL: u, Database: env("LOGGED_CLICKHOUSE_DB", "logged"),
			User: env("LOGGED_CLICKHOUSE_USER", ""), Password: env("LOGGED_CLICKHOUSE_PASSWORD", ""),
			StoragePolicy: env("LOGGED_CLICKHOUSE_STORAGE_POLICY", ""), HotDays: envInt("LOGGED_CLICKHOUSE_HOT_DAYS", 0)}, true)
		if err != nil {
			return err
		}
		st = ch
		slog.Info("event store: clickhouse", "url", u)
	} else {
		mem = store.NewMemory(envInt("LOGGED_MEMORY_MAX_EVENTS", 400_000))
		st = mem
		slog.Warn("event store: in-memory (demo/dev only; data is lost on restart)")
	}
	defer st.Close()

	// Metadata store
	var docs meta.DocStore
	if dsn := env("LOGGED_POSTGRES_DSN", ""); dsn != "" && !demoMode {
		pg, err := meta.NewPGDocs(ctx, dsn)
		if err != nil {
			return err
		}
		docs = pg
		slog.Info("metadata store: postgres", "rls", pg.RLSEnabled())
	} else {
		docs = meta.NewMemDocs()
		slog.Warn("metadata store: in-memory (demo/dev only)")
	}
	m := meta.New(docs, secret)
	defer m.Close()

	// Engine, correlation, notifications, pipeline
	parser := parse.New()
	eng := detect.NewEngine()
	corr := correlate.New(m)
	nd := notify.New(m, publicURL)
	corr.Notify = nd.Enqueue
	pipe := ingest.New(parser, st, eng, corr, m)
	pipe.Workers = envInt("LOGGED_DETECT_WORKERS", max(1, runtime.NumCPU()/2))
	if p := env("LOGGED_GEOIP_DB", ""); p != "" {
		g, err := geo.Open(p)
		if err != nil {
			slog.Warn("geoip database not loaded", "path", p, "err", err)
		} else {
			pipe.Geo = g
			defer g.Close()
		}
	}

	conns := connectors.NewScheduler(m, pipe.SubmitEvents, parser)
	graphID, graphSecret := env("LOGGED_GRAPH_CLIENT_ID", env("LOGGED_ENTRA_CLIENT_ID", "")), env("LOGGED_GRAPH_CLIENT_SECRET", env("LOGGED_ENTRA_CLIENT_SECRET", ""))
	if graphID != "" && graphSecret != "" {
		conns.Defaults["entra_id"] = map[string]string{"client_id": graphID, "client_secret": graphSecret}
	}

	entraCfg := auth.EntraConfig{ClientID: env("LOGGED_ENTRA_CLIENT_ID", ""), ClientSecret: env("LOGGED_ENTRA_CLIENT_SECRET", ""),
		RedirectURL: env("LOGGED_ENTRA_REDIRECT_URL", publicURL+"/auth/callback"), ProviderTenantID: strings.ToLower(env("LOGGED_ENTRA_PROVIDER_TENANT_ID", "")),
		Authority: env("LOGGED_ENTRA_AUTHORITY", "")}
	var entra *auth.Entra
	if entraCfg.Enabled() {
		if entraCfg.ProviderTenantID == "" {
			return errors.New("LOGGED_ENTRA_PROVIDER_TENANT_ID is required with Entra sign-in (BlackHawk's directory id)")
		}
		entra = auth.NewEntra(entraCfg)
		slog.Info("entra sign-in enabled", "provider_tenant", entraCfg.ProviderTenantID)
	}
	secure := strings.HasPrefix(publicURL, "https://")
	sess := auth.NewSessions(secret, secure)

	cfg := server.Config{PublicURL: publicURL, SecureCookies: secure, LocalLogin: envBool("LOGGED_LOCAL_LOGIN", entra == nil), Demo: demoMode,
		MinRetentionDays: envInt("LOGGED_MIN_RETENTION_DAYS", 365), DefaultRetentionDays: envInt("LOGGED_DEFAULT_RETENTION_DAYS", 395),
		MaxRetentionDays: envInt("LOGGED_MAX_RETENTION_DAYS", 3650), RulesDir: env("LOGGED_RULES_DIR", ""), TrustProxy: envBool("LOGGED_TRUST_PROXY", false),
		ClientIPHeader: env("LOGGED_CLIENT_IP_HEADER", ""),
		MetricsToken:   env("LOGGED_METRICS_TOKEN", ""),
		DownloadsDir:   env("LOGGED_DOWNLOADS_DIR", "/usr/share/logged/downloads"),
		FrameAncestors: strings.FieldsFunc(env("LOGGED_FRAME_ANCESTORS", ""), func(r rune) bool { return r == ',' || r == ' ' })}
	srv := server.New(cfg, m, st, pipe, eng, corr, nd, conns, sess, entra, version)
	// CVE matching for scanner results: Shodan CVEDB by default (free, no key);
	// any CVEDB-compatible mirror via LOGGED_CVEDB_URL; off in demo mode.
	if cveMode := env("LOGGED_CVE_LOOKUP", map[bool]string{true: "off", false: "on"}[demoMode]); cveMode != "off" {
		srv.CVE = vulndb.New(env("LOGGED_CVEDB_URL", ""))
	}

	if demoMode {
		if os.Getenv("GOMEMLIMIT") == "" {
			debug.SetMemoryLimit(int64(envInt("LOGGED_DEMO_MEMORY_MB", 700)) << 20)
		}
		if err := demo.Seed(ctx, m); err != nil {
			return fmt.Errorf("demo seed: %w", err)
		}
		pipe.GeoFallback = demo.GeoLookup
	}
	if err := srv.SyncRules(ctx); err != nil {
		return fmt.Errorf("rules: %w", err)
	}
	if err := srv.ReloadAllowlist(ctx); err != nil {
		return fmt.Errorf("allowlist: %w", err)
	}
	if err := srv.ReloadIntel(ctx); err != nil {
		return fmt.Errorf("intel: %w", err)
	}
	if err := bootstrapAdmin(ctx, m); err != nil {
		return err
	}
	srv.ApplyEntraDefaults(ctx) // an Entra app saved in Settings also reads client logs
	if demoMode {
		if srv.CVE == nil {
			srv.CVE = demo.CVEStub{} // offline CVE data for the demo's devices
		}
		if err := demo.SeedScans(ctx, m, srv.IngestScan); err != nil {
			return fmt.Errorf("demo scans: %w", err)
		}
	}

	// Threat-intel feeds: chosen in Settings > Threat intel, or headless with
	// LOGGED_INTEL_FEEDS="feodo:auto,spamhaus-drop:auto,threatfox" (review is
	// the default mode) plus LOGGED_ABUSECH_KEY / LOGGED_OTX_KEY.
	feedKeys := map[string]string{"abusech": os.Getenv("LOGGED_ABUSECH_KEY"), "otx": os.Getenv("LOGGED_OTX_KEY")}
	feedSubs := map[string]string{}
	for _, f := range strings.Split(env("LOGGED_INTEL_FEEDS", ""), ",") {
		if id, mode, _ := strings.Cut(strings.TrimSpace(f), ":"); id != "" {
			feedSubs[id] = mode
		}
	}
	if demoMode {
		srv.FeedFetch = demo.FeedItems // no downloads in the demo
		// no registry or DNS lookups in the demo either
		srv.OwnerHook, srv.PublicNames, srv.InternalNames = demo.OwnerOf, demo.PublicNames, demo.InternalNames
		srv.DemoAI = true
		srv.AIHook = func(c ai.Config) (ai.Provider, error) { // the demo assistant until a real model is set up
			if c.Provider == "demo" {
				return demo.Assistant{}, nil
			}
			return ai.New(c)
		}
		feedKeys = map[string]string{"abusech": "demo"}
		feedSubs = map[string]string{"threatfox": "review", "urlhaus": "review", "malwarebazaar": "review", "feodo": "auto",
			"spamhaus-drop": "auto", "tor-exits": "review", "openphish": "review"}
	}
	if err := srv.ConfigureFeeds(ctx, feedKeys, feedSubs); err != nil {
		return fmt.Errorf("intel feeds: %w", err)
	}

	wg := pipe.Start(ctx)
	go nd.Run(ctx)
	if demoMode {
		go demo.NewGenerator(pipe, m, float64(envInt("LOGGED_DEMO_RATE", 30))).Run(ctx, time.Duration(envInt("LOGGED_DEMO_DAYS", 7))*24*time.Hour)
	} else {
		go conns.Start(ctx)
	}
	go housekeeping(ctx, srv, mem, st, m)
	go srv.RunFeeds(ctx)

	hs := &http.Server{Addr: listen, Handler: srv, ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 120 * time.Second,
		WriteTimeout: 120 * time.Second, IdleTimeout: 120 * time.Second, MaxHeaderBytes: 1 << 20}
	errc := make(chan error, 1)
	go func() {
		slog.Info("logged-server listening", "addr", listen, "url", publicURL, "version", version, "demo", demoMode)
		if cert, key := env("LOGGED_TLS_CERT", ""), env("LOGGED_TLS_KEY", ""); cert != "" && key != "" {
			errc <- hs.ListenAndServeTLS(cert, key)
		} else {
			errc <- hs.ListenAndServe()
		}
	}()
	select {
	case err := <-errc:
		if !errors.Is(err, http.ErrServerClosed) {
			return err
		}
	case <-ctx.Done():
	}
	slog.Info("shutting down")
	sctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	_ = hs.Shutdown(sctx)
	stop()
	wg.Wait()
	return nil
}

// bootstrapAdmin creates the first provider admin for local sign-in when configured.
func bootstrapAdmin(ctx context.Context, m *meta.Meta) error {
	email, pw := env("LOGGED_BOOTSTRAP_ADMIN_EMAIL", ""), env("LOGGED_BOOTSTRAP_ADMIN_PASSWORD", "")
	if email == "" || pw == "" {
		return nil
	}
	if _, err := m.UserByEmail(ctx, email); err == nil {
		return nil
	}
	h, err := server.HashPassword(pw)
	if err != nil {
		return fmt.Errorf("bootstrap admin: %w", err)
	}
	slog.Info("bootstrap: creating provider admin", "email", email)
	return m.PutUser(ctx, &meta.User{Email: email, Name: "Break-glass admin", Role: meta.RoleMSSPAdmin, PasswordHash: h, Source: "local"})
}

func housekeeping(ctx context.Context, srv *server.Server, mem *store.Memory, st store.EventStore, m *meta.Meta) {
	intel := time.NewTicker(5 * time.Minute)
	daily := time.NewTicker(time.Hour)
	defer intel.Stop()
	defer daily.Stop()
	lastArchive := ""
	for {
		select {
		case <-ctx.Done():
			fctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			srv.FlushAllowHits(fctx) // counts since the last flush
			cancel()
			return
		case <-intel.C:
			_ = srv.ReloadIntel(ctx)
			_ = srv.ReloadAllowlist(ctx) // drops entries that expired
			srv.FlushAllowHits(ctx)
		case now := <-daily.C:
			if mem != nil {
				mem.Purge(now)
			}
			// Daily compliance archive of yesterday's events to S3 (ClickHouse only).
			ch, ok := st.(*store.ClickHouse)
			s3 := env("LOGGED_ARCHIVE_S3_URL", "")
			day := now.UTC().AddDate(0, 0, -1).Format("2006-01-02")
			if !ok || s3 == "" || now.UTC().Hour() != 1 || lastArchive == day {
				continue
			}
			lastArchive = day
			ts, err := m.ListTenants(ctx, meta.AllScope)
			if err != nil {
				continue
			}
			for _, t := range ts {
				d, _ := time.Parse("2006-01-02", day)
				if err := ch.ArchiveDay(ctx, t.ID, d, s3, env("LOGGED_ARCHIVE_S3_KEY", ""), env("LOGGED_ARCHIVE_S3_SECRET", "")); err != nil {
					slog.Error("archive failed", "tenant", t.ID, "day", day, "err", err)
				}
			}
			slog.Info("archive complete", "day", day, "tenants", len(ts))
		}
	}
}

// probe is the container HEALTHCHECK: distroless images have no curl/wget.
func probe(listen string, tls bool) int {
	host, port, err := net.SplitHostPort(listen)
	if err != nil {
		return 1
	}
	if host == "" || host == "0.0.0.0" || host == "::" {
		host = "127.0.0.1"
	}
	scheme := "http"
	client := &http.Client{Timeout: 4 * time.Second}
	if tls {
		scheme = "https"
		client.Transport = &http.Transport{TLSClientConfig: &cryptotls.Config{InsecureSkipVerify: true}} // loopback self-probe only
	}
	resp, err := client.Get(scheme + "://" + net.JoinHostPort(host, port) + "/healthz")
	if err != nil {
		return 1
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return 1
	}
	return 0
}
