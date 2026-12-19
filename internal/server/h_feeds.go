package server

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/bhd-cap/logged/internal/intelfeed"
	"github.com/bhd-cap/logged/internal/meta"
)

// Threat-intel feeds: subscribe to public feeds, pull them into a staging
// area grouped by threat, and apply threats to every client or chosen
// clients, by hand or automatically.

type feedSub struct {
	Enabled       bool      `json:"enabled"`
	Mode          string    `json:"mode"`                 // review (stage only) or auto (apply every pull)
	TenantIDs     []string  `json:"tenant_ids,omitempty"` // auto-apply scope; empty = all clients
	IntervalHours int       `json:"interval_hours"`
	TTLDays       int       `json:"ttl_days"`
	MinConfidence int       `json:"min_confidence,omitempty"`
	LastRun       time.Time `json:"last_run,omitzero"`
	LastOK        time.Time `json:"last_ok,omitzero"`
	LastError     string    `json:"last_error,omitempty"`
	LastCount     int       `json:"last_count"`
	LastApplied   int       `json:"last_applied"`
}

// autoThreat applies a threat's new indicators on every pull.
type autoThreat struct {
	Threat    string    `json:"threat"`
	TenantIDs []string  `json:"tenant_ids,omitempty"` // empty = all clients
	TTLDays   int       `json:"ttl_days,omitempty"`
	By        string    `json:"by"`
	At        time.Time `json:"at"`
}

type feedConfig struct {
	Subs        map[string]*feedSub `json:"subs"`
	KeysEnc     map[string]string   `json:"keys_enc,omitempty"`
	Custom      []intelfeed.Feed    `json:"custom,omitempty"`
	AutoThreats []autoThreat        `json:"auto_threats,omitempty"`
}

type stagedFeed struct {
	Feed     string           `json:"feed"`
	PulledAt time.Time        `json:"pulled_at"`
	Items    []intelfeed.Item `json:"items"`
}

func (c *feedConfig) feeds() []intelfeed.Feed {
	return append(intelfeed.Catalog(), c.Custom...)
}

func (c *feedConfig) feed(id string) (intelfeed.Feed, bool) {
	for _, f := range c.feeds() {
		if f.ID == id {
			return f, true
		}
	}
	return intelfeed.Feed{}, false
}

func (c *feedConfig) sub(f intelfeed.Feed) *feedSub {
	if s := c.Subs[f.ID]; s != nil {
		return s
	}
	return &feedSub{Mode: "review", IntervalHours: f.IntervalHours, TTLDays: f.TTLDays, MinConfidence: defaultConfidence(f)}
}

func defaultConfidence(f intelfeed.Feed) int {
	if f.Confidence {
		return 50
	}
	return 0
}

func (c *feedConfig) auto(threat string) *autoThreat {
	for i := range c.AutoThreats {
		if strings.EqualFold(c.AutoThreats[i].Threat, threat) {
			return &c.AutoThreats[i]
		}
	}
	return nil
}

// loadFeeds reads the feed configuration; callers that change it hold feedMu.
func (s *Server) loadFeeds(ctx context.Context) *feedConfig {
	var c feedConfig
	_ = s.Meta.GetSetting(ctx, "intel_feeds", &c)
	if c.Subs == nil {
		c.Subs = map[string]*feedSub{}
	}
	if c.KeysEnc == nil {
		c.KeysEnc = map[string]string{}
	}
	return &c
}

func (s *Server) saveFeeds(ctx context.Context, c *feedConfig) error {
	return s.Meta.PutSetting(ctx, "intel_feeds", c)
}

// updateFeeds applies fn to the stored configuration under the lock.
func (s *Server) updateFeeds(ctx context.Context, fn func(*feedConfig) error) (*feedConfig, error) {
	s.feedMu.Lock()
	defer s.feedMu.Unlock()
	c := s.loadFeeds(ctx)
	if err := fn(c); err != nil {
		return nil, err
	}
	return c, s.saveFeeds(ctx, c)
}

func (s *Server) feedKey(c *feedConfig, provider string) string {
	if provider == "" || c.KeysEnc[provider] == "" {
		return ""
	}
	b, err := s.Meta.Crypter().Decrypt(c.KeysEnc[provider])
	if err != nil {
		return ""
	}
	return string(b)
}

// staged returns a feed's latest pull (cached; nil when never pulled).
func (s *Server) staged(ctx context.Context, id string) *stagedFeed {
	s.feedMu.Lock()
	defer s.feedMu.Unlock()
	if s.feedStage == nil {
		s.feedStage = map[string]*stagedFeed{}
	}
	if st, ok := s.feedStage[id]; ok {
		return st
	}
	var st stagedFeed
	if err := s.Meta.GetSetting(ctx, "intel_staged:"+id, &st); err != nil || st.Feed == "" {
		s.feedStage[id] = nil
		return nil
	}
	s.feedStage[id] = &st
	return &st
}

func (s *Server) setStaged(ctx context.Context, st *stagedFeed) error {
	if err := s.Meta.PutSetting(ctx, "intel_staged:"+st.Feed, st); err != nil {
		return err
	}
	s.feedMu.Lock()
	if s.feedStage == nil {
		s.feedStage = map[string]*stagedFeed{}
	}
	s.feedStage[st.Feed] = st
	s.feedMu.Unlock()
	return nil
}

// ---------------------------------------------------------------------------
// pulling

func (s *Server) fetchFeed(ctx context.Context, f intelfeed.Feed, key string) ([]intelfeed.Item, error) {
	if s.FeedFetch != nil {
		return s.FeedFetch(ctx, f, key)
	}
	if f.Custom {
		if err := publicURL(ctx, f.URL); err != nil {
			return nil, err
		}
	}
	return intelfeed.Fetch(ctx, nil, f, key)
}

// pullFeed downloads a feed, stages it and applies what's set to apply automatically.
func (s *Server) pullFeed(ctx context.Context, id string) (*feedSub, error) {
	if _, busy := s.feedPulls.LoadOrStore(id, struct{}{}); busy {
		return nil, errf(409, "this feed is already being pulled")
	}
	defer s.feedPulls.Delete(id)
	s.feedMu.Lock()
	cfg := s.loadFeeds(ctx)
	s.feedMu.Unlock()
	f, ok := cfg.feed(id)
	if !ok {
		return nil, meta.ErrNotFound
	}
	sub := cfg.sub(f)
	items, err := s.fetchFeed(ctx, f, s.feedKey(cfg, f.Key))
	now := time.Now().UTC()
	applied := 0
	if err == nil {
		if sub.MinConfidence > 0 {
			items = slices.DeleteFunc(items, func(it intelfeed.Item) bool { return it.Confidence > 0 && it.Confidence < sub.MinConfidence })
		}
		err = s.setStaged(ctx, &stagedFeed{Feed: id, PulledAt: now, Items: items})
	}
	if err == nil {
		if sub.Enabled && sub.Mode == "auto" {
			applied, err = s.applyItems(ctx, f, items, sub.TenantIDs, sub.TTLDays)
		} else {
			for _, at := range cfg.AutoThreats {
				var match []intelfeed.Item
				for _, it := range items {
					if strings.EqualFold(it.Threat, at.Threat) {
						match = append(match, it)
					}
				}
				n, aerr := s.applyItems(ctx, f, match, at.TenantIDs, firstPositive(at.TTLDays, sub.TTLDays))
				applied += n
				if aerr != nil {
					err = aerr
					break
				}
			}
		}
		if applied > 0 {
			_ = s.ReloadIntel(ctx)
		}
	}
	cfg, uerr := s.updateFeeds(ctx, func(c *feedConfig) error {
		cur := c.sub(f)
		cur.LastRun = now
		if err != nil {
			cur.LastError = err.Error()
		} else {
			cur.LastError, cur.LastOK, cur.LastCount, cur.LastApplied = "", now, len(items), applied
		}
		c.Subs[id] = cur
		return nil
	})
	if uerr != nil {
		return nil, uerr
	}
	if err != nil {
		slog.Warn("threat intel feed pull failed", "feed", id, "err", err)
	} else {
		slog.Info("threat intel feed pulled", "feed", id, "indicators", len(items), "applied", applied)
	}
	return cfg.Subs[id], nil
}

func firstPositive(v ...int) int {
	for _, n := range v {
		if n > 0 {
			return n
		}
	}
	return 0
}

// applyItems turns staged items into active indicators for each scope.
// Re-applying refreshes the expiry, so indicators that drop off a feed age out.
func (s *Server) applyItems(ctx context.Context, f intelfeed.Feed, items []intelfeed.Item, tenants []string, ttlDays int) (int, error) {
	if len(items) == 0 {
		return 0, nil
	}
	scopes := tenants
	if len(scopes) == 0 {
		scopes = []string{""}
	}
	ttl := time.Duration(firstPositive(ttlDays, f.TTLDays, 30)) * 24 * time.Hour
	now := time.Now().UTC()
	n := 0
	for _, tid := range scopes {
		for _, it := range items {
			if ctx.Err() != nil {
				return n, ctx.Err()
			}
			ind := &meta.Indicator{TenantID: tid, Type: it.Type, Value: it.Value, Source: f.Name, Severity: it.Severity,
				Description: it.Threat + " (" + strings.ToLower(f.Lists) + ", " + f.Provider + ")", Threat: it.Threat, FeedID: f.ID,
				Confidence: it.Confidence, Ref: it.Ref, LastSeen: it.Seen, ExpiresAt: now.Add(ttl)}
			if err := s.Meta.PutIndicator(ctx, ind); err != nil {
				return n, err
			}
			n++
		}
	}
	return n, nil
}

// ConfigureFeeds sets feed keys and subscriptions (id -> review or auto) for
// headless installs and the demo. It does nothing once feeds were configured.
func (s *Server) ConfigureFeeds(ctx context.Context, keys map[string]string, subs map[string]string) error {
	_, err := s.updateFeeds(ctx, func(c *feedConfig) error {
		if len(c.Subs) > 0 || len(c.KeysEnc) > 0 {
			return nil
		}
		for k, v := range keys {
			if v != "" {
				c.KeysEnc[k] = s.Meta.Crypter().Encrypt([]byte(v))
			}
		}
		for id, mode := range subs {
			f, ok := c.feed(id)
			if !ok {
				slog.Warn("unknown threat intel feed", "feed", id)
				continue
			}
			if f.Key != "" && c.KeysEnc[f.Key] == "" {
				slog.Warn("threat intel feed needs a key", "feed", id, "key", intelfeed.Keys[f.Key].Name)
				continue
			}
			sub := c.sub(f)
			sub.Enabled, sub.Mode = true, map[bool]string{true: "auto", false: "review"}[mode == "auto"]
			c.Subs[id] = sub
		}
		return nil
	})
	return err
}

// RunFeeds pulls subscribed feeds when they're due and prunes expired indicators.
func (s *Server) RunFeeds(ctx context.Context) {
	tick := time.NewTicker(5 * time.Minute)
	defer tick.Stop()
	lastPrune := time.Time{}
	for {
		s.feedMu.Lock()
		cfg := s.loadFeeds(ctx)
		s.feedMu.Unlock()
		for _, f := range cfg.feeds() {
			sub := cfg.Subs[f.ID]
			if sub == nil || !sub.Enabled {
				continue
			}
			every := time.Duration(firstPositive(sub.IntervalHours, f.IntervalHours, 24)) * time.Hour
			if sub.LastRun.IsZero() || time.Since(sub.LastRun) >= every {
				if _, err := s.pullFeed(ctx, f.ID); err != nil && ctx.Err() == nil {
					slog.Warn("threat intel feed", "feed", f.ID, "err", err)
				}
			}
		}
		if time.Since(lastPrune) > time.Hour {
			lastPrune = time.Now()
			if n := s.pruneIndicators(ctx); n > 0 {
				slog.Info("expired threat intel indicators removed", "count", n)
				_ = s.ReloadIntel(ctx)
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

// pruneIndicators deletes indicators that expired more than a day ago.
func (s *Server) pruneIndicators(ctx context.Context) int {
	inds, err := s.Meta.ListIndicators(ctx, meta.AllScope, 0)
	if err != nil {
		return 0
	}
	cut := time.Now().Add(-24 * time.Hour)
	n := 0
	for _, i := range inds {
		if !i.ExpiresAt.IsZero() && i.ExpiresAt.Before(cut) {
			if s.Meta.DeleteIndicator(ctx, meta.AllScope, i.ID) == nil {
				n++
			}
		}
	}
	return n
}

// publicURL refuses custom feed URLs that point into private networks.
func publicURL(ctx context.Context, raw string) error {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return fmt.Errorf("use an http or https URL")
	}
	ips, err := net.DefaultResolver.LookupIPAddr(ctx, u.Hostname())
	if err != nil {
		return fmt.Errorf("can't resolve %s", u.Hostname())
	}
	for _, ip := range ips {
		a := ip.IP
		if a.IsLoopback() || a.IsPrivate() || a.IsLinkLocalUnicast() || a.IsUnspecified() || a.IsLinkLocalMulticast() {
			return fmt.Errorf("%s points to a private address; feeds must be on the internet", u.Hostname())
		}
	}
	return nil
}

// ---------------------------------------------------------------------------
// handlers

func providerOnly(rc *reqCtx) error {
	if !rc.P.IsProvider() {
		return errForbidden
	}
	return nil
}

// withinReach: staff limited to some clients can't apply to (or withdraw from) all of them.
func withinReach(rc *reqCtx, tenants []string) error {
	if rc.MS.All {
		return nil
	}
	if len(tenants) == 0 {
		return errf(403, "you can apply intel only to the clients you work on; choose them")
	}
	for _, t := range tenants {
		if !rc.MS.Allows(t) {
			return errForbidden
		}
	}
	return nil
}

// GET /intel/feeds
func (s *Server) listFeeds(w http.ResponseWriter, r *http.Request, rc *reqCtx) error {
	if err := providerOnly(rc); err != nil {
		return err
	}
	s.feedMu.Lock()
	cfg := s.loadFeeds(r.Context())
	s.feedMu.Unlock()
	type row struct {
		intelfeed.Feed
		Sub      *feedSub  `json:"subscription"`
		Staged   int       `json:"staged"`
		PulledAt time.Time `json:"pulled_at,omitzero"`
		Pulling  bool      `json:"pulling"`
		KeySet   bool      `json:"key_set"`
	}
	out := []row{}
	for _, f := range cfg.feeds() {
		x := row{Feed: f, Sub: cfg.sub(f), KeySet: f.Key == "" || cfg.KeysEnc[f.Key] != ""}
		if st := s.staged(r.Context(), f.ID); st != nil {
			x.Staged, x.PulledAt = len(st.Items), st.PulledAt
		}
		_, x.Pulling = s.feedPulls.Load(f.ID)
		out = append(out, x)
	}
	keys := map[string]any{}
	for k, v := range intelfeed.Keys {
		keys[k] = map[string]any{"name": v.Name, "help": v.Help, "url": v.URL, "set": cfg.KeysEnc[k] != ""}
	}
	writeJSON(w, 200, map[string]any{"feeds": out, "keys": keys, "auto_threats": cfg.AutoThreats})
	return nil
}

func (s *Server) checkTenants(ctx context.Context, ids []string) error {
	for _, id := range ids {
		if _, err := s.Meta.GetTenant(ctx, meta.AllScope, id); err != nil {
			return errf(400, "unknown client %q", id)
		}
	}
	return nil
}

// PUT /intel/feeds/{id} {enabled, mode, tenant_ids, interval_hours, ttl_days, min_confidence}
func (s *Server) putFeed(w http.ResponseWriter, r *http.Request, rc *reqCtx) error {
	var b struct {
		Enabled       *bool     `json:"enabled"`
		Mode          *string   `json:"mode"`
		TenantIDs     *[]string `json:"tenant_ids"`
		IntervalHours *int      `json:"interval_hours"`
		TTLDays       *int      `json:"ttl_days"`
		MinConfidence *int      `json:"min_confidence"`
	}
	if err := decode(r, &b); err != nil {
		return err
	}
	if b.TenantIDs != nil {
		if len(*b.TenantIDs) > 500 {
			return errf(400, "too many clients")
		}
		if err := s.checkTenants(r.Context(), *b.TenantIDs); err != nil {
			return err
		}
	}
	id := r.PathValue("id")
	var firstPull bool
	cfg, err := s.updateFeeds(r.Context(), func(c *feedConfig) error {
		f, ok := c.feed(id)
		if !ok {
			return meta.ErrNotFound
		}
		sub := c.sub(f)
		if b.Enabled != nil {
			if *b.Enabled && f.Key != "" && c.KeysEnc[f.Key] == "" {
				return errf(400, "%s needs a %s first", f.Name, intelfeed.Keys[f.Key].Name)
			}
			firstPull = *b.Enabled && !sub.Enabled
			sub.Enabled = *b.Enabled
		}
		if b.Mode != nil {
			if *b.Mode != "review" && *b.Mode != "auto" {
				return errf(400, "mode must be review or auto")
			}
			sub.Mode = *b.Mode
		}
		if b.TenantIDs != nil {
			sub.TenantIDs = *b.TenantIDs
		}
		if b.IntervalHours != nil {
			if *b.IntervalHours < 1 || *b.IntervalHours > 168 {
				return errf(400, "check between every 1 and 168 hours")
			}
			sub.IntervalHours = *b.IntervalHours
		}
		if b.TTLDays != nil {
			if *b.TTLDays < 1 || *b.TTLDays > 365 {
				return errf(400, "indicators expire after 1 to 365 days")
			}
			sub.TTLDays = *b.TTLDays
		}
		if b.MinConfidence != nil {
			if *b.MinConfidence < 0 || *b.MinConfidence > 100 {
				return errf(400, "minimum confidence is 0 to 100")
			}
			sub.MinConfidence = *b.MinConfidence
		}
		c.Subs[id] = sub
		return nil
	})
	if err != nil {
		return err
	}
	sub := cfg.Subs[id]
	s.audit(r, rc, "", "update", "intel_feed", id, fmt.Sprintf("enabled=%v mode=%s clients=%s", sub.Enabled, sub.Mode, scopeText(sub.TenantIDs)))
	if firstPull {
		go func() { _, _ = s.pullFeed(context.WithoutCancel(r.Context()), id) }()
	}
	writeJSON(w, 200, sub)
	return nil
}

func scopeText(ids []string) string {
	if len(ids) == 0 {
		return "all"
	}
	return strings.Join(ids, ",")
}

// PUT /intel/feed-keys {provider, key}; an empty key removes it.
func (s *Server) putFeedKey(w http.ResponseWriter, r *http.Request, rc *reqCtx) error {
	var b struct {
		Provider string `json:"provider"`
		Key      string `json:"key"`
	}
	if err := decode(r, &b); err != nil {
		return err
	}
	if _, ok := intelfeed.Keys[b.Provider]; !ok {
		return errf(400, "unknown provider")
	}
	b.Key = strings.TrimSpace(b.Key)
	if len(b.Key) > 500 || strings.ContainsAny(b.Key, " \r\n\t") {
		return errf(400, "that doesn't look like an API key")
	}
	_, err := s.updateFeeds(r.Context(), func(c *feedConfig) error {
		if b.Key == "" {
			delete(c.KeysEnc, b.Provider)
			for _, f := range c.feeds() { // feeds can't run without it
				if f.Key == b.Provider && c.Subs[f.ID] != nil {
					c.Subs[f.ID].Enabled = false
				}
			}
			return nil
		}
		c.KeysEnc[b.Provider] = s.Meta.Crypter().Encrypt([]byte(b.Key))
		return nil
	})
	if err != nil {
		return err
	}
	s.audit(r, rc, "", "update", "intel_feed_key", b.Provider, map[bool]string{true: "removed", false: "set"}[b.Key == ""])
	writeJSON(w, 200, map[string]any{"provider": b.Provider, "set": b.Key != ""})
	return nil
}

// POST /intel/feeds {name, url, threat, severity, ttl_days, interval_hours}: a custom list (one indicator per line).
func (s *Server) addCustomFeed(w http.ResponseWriter, r *http.Request, rc *reqCtx) error {
	var b struct {
		Name          string `json:"name"`
		URL           string `json:"url"`
		Threat        string `json:"threat"`
		Description   string `json:"description"`
		Severity      uint8  `json:"severity"`
		TTLDays       int    `json:"ttl_days"`
		IntervalHours int    `json:"interval_hours"`
	}
	if err := decode(r, &b); err != nil {
		return err
	}
	b.Name, b.URL = strings.TrimSpace(b.Name), strings.TrimSpace(b.URL)
	if b.Name == "" || len(b.Name) > 80 || len(b.Threat) > 120 || len(b.Description) > 500 {
		return errf(400, "give the feed a name (up to 80 characters)")
	}
	if err := publicURL(r.Context(), b.URL); err != nil {
		return errf(400, "%v", err)
	}
	if b.Severity < 1 || b.Severity > 5 {
		b.Severity = 3
	}
	raw := make([]byte, 4)
	_, _ = rand.Read(raw)
	f := intelfeed.Feed{ID: "custom-" + hex.EncodeToString(raw), Name: b.Name, Provider: "Custom", Lists: "Custom list",
		Description: firstNonEmpty(b.Description, "A list you added: one IP, range, domain, URL or hash per line."),
		Types:       []string{"ip", "cidr", "domain", "url", "hash"}, Severity: b.Severity, TTLDays: firstPositive(b.TTLDays, 30),
		IntervalHours: firstPositive(b.IntervalHours, 24), Threat: firstNonEmpty(strings.TrimSpace(b.Threat), b.Name), Custom: true, Format: "plain", URL: b.URL}
	if f.TTLDays > 365 || f.IntervalHours > 168 {
		return errf(400, "check at least weekly, and expire indicators within a year")
	}
	if _, err := s.updateFeeds(r.Context(), func(c *feedConfig) error {
		if len(c.Custom) >= 50 {
			return errf(400, "up to 50 custom feeds")
		}
		c.Custom = append(c.Custom, f)
		return nil
	}); err != nil {
		return err
	}
	s.audit(r, rc, "", "create", "intel_feed", f.ID, f.Name+" "+f.URL)
	writeJSON(w, 201, f)
	return nil
}

// DELETE /intel/feeds/{id}: custom feeds only. Applied indicators stay until they expire.
func (s *Server) deleteFeed(w http.ResponseWriter, r *http.Request, rc *reqCtx) error {
	id := r.PathValue("id")
	if _, err := s.updateFeeds(r.Context(), func(c *feedConfig) error {
		i := slices.IndexFunc(c.Custom, func(f intelfeed.Feed) bool { return f.ID == id })
		if i < 0 {
			return errf(400, "only custom feeds can be removed; turn catalog feeds off instead")
		}
		c.Custom = slices.Delete(c.Custom, i, i+1)
		delete(c.Subs, id)
		return nil
	}); err != nil {
		return err
	}
	_ = s.Meta.PutSetting(r.Context(), "intel_staged:"+id, stagedFeed{})
	s.feedMu.Lock()
	delete(s.feedStage, id)
	s.feedMu.Unlock()
	s.audit(r, rc, "", "delete", "intel_feed", id, "")
	writeJSON(w, 200, map[string]string{"status": "deleted"})
	return nil
}

// POST /intel/feeds/{id}/pull
func (s *Server) pullFeedNow(w http.ResponseWriter, r *http.Request, rc *reqCtx) error {
	if err := providerOnly(rc); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 3*time.Minute)
	defer cancel()
	sub, err := s.pullFeed(ctx, r.PathValue("id"))
	if err != nil {
		return err
	}
	s.audit(r, rc, "", "pull", "intel_feed", r.PathValue("id"), fmt.Sprintf("%d indicators", sub.LastCount))
	writeJSON(w, 200, sub)
	return nil
}

// stagedItems gathers staged items from every feed (or one).
func (s *Server) stagedItems(ctx context.Context, cfg *feedConfig, only string) ([]intelfeed.Sourced, map[string]time.Time) {
	var all []intelfeed.Sourced
	pulled := map[string]time.Time{}
	for _, f := range cfg.feeds() {
		if only != "" && f.ID != only {
			continue
		}
		st := s.staged(ctx, f.ID)
		if st == nil {
			continue
		}
		pulled[f.ID] = st.PulledAt
		for _, it := range st.Items {
			all = append(all, intelfeed.Sourced{Item: it, Feed: f.ID})
		}
	}
	return all, pulled
}

// GET /intel/threats?feed=&q=&limit=
func (s *Server) listThreats(w http.ResponseWriter, r *http.Request, rc *reqCtx) error {
	if err := providerOnly(rc); err != nil {
		return err
	}
	s.feedMu.Lock()
	cfg := s.loadFeeds(r.Context())
	s.feedMu.Unlock()
	items, pulled := s.stagedItems(r.Context(), cfg, r.URL.Query().Get("feed"))
	groups := intelfeed.Group(items, time.Now())
	q := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("q")))
	// how much of each threat is active, and where
	set := s.Engine.Intel()
	type appliedInfo struct {
		count  int
		scopes map[string]bool
	}
	applied := map[string]*appliedInfo{}
	for _, it := range items {
		sc := set.Scopes(it.Type, it.Value, it.Threat)
		if len(sc) == 0 {
			continue
		}
		a := applied[it.Threat]
		if a == nil {
			a = &appliedInfo{scopes: map[string]bool{}}
			applied[it.Threat] = a
		}
		a.count++
		for _, t := range sc {
			a.scopes[t] = true
		}
	}
	type row struct {
		intelfeed.Threat
		Applied     int         `json:"applied"`
		AppliedTo   []string    `json:"applied_to"` // "" = all clients
		Automatic   *autoThreat `json:"automatic,omitempty"`
		AutoByFeeds []string    `json:"auto_by_feeds,omitempty"`
	}
	autoFeeds := map[string]bool{}
	for id, sub := range cfg.Subs {
		if sub.Enabled && sub.Mode == "auto" {
			autoFeeds[id] = true
		}
	}
	limit := intParam(r, "limit", 300, 2000)
	out := []row{}
	for _, g := range groups {
		if q != "" && !strings.Contains(strings.ToLower(g.Name), q) {
			continue
		}
		x := row{Threat: g, AppliedTo: []string{}, Automatic: cfg.auto(g.Name)}
		if a := applied[g.Name]; a != nil {
			x.Applied = a.count
			for t := range a.scopes {
				x.AppliedTo = append(x.AppliedTo, t)
			}
			sort.Strings(x.AppliedTo)
		}
		for _, f := range g.Feeds {
			if autoFeeds[f] {
				x.AutoByFeeds = append(x.AutoByFeeds, f)
			}
		}
		out = append(out, x)
		if len(out) >= limit {
			break
		}
	}
	writeJSON(w, 200, map[string]any{"threats": out, "total": len(groups), "indicators": len(items), "pulled": pulled})
	return nil
}

// GET /intel/threats/indicators?threat=&feed=&limit=
func (s *Server) threatIndicators(w http.ResponseWriter, r *http.Request, rc *reqCtx) error {
	if err := providerOnly(rc); err != nil {
		return err
	}
	name := r.URL.Query().Get("threat")
	s.feedMu.Lock()
	cfg := s.loadFeeds(r.Context())
	s.feedMu.Unlock()
	items, _ := s.stagedItems(r.Context(), cfg, r.URL.Query().Get("feed"))
	limit := intParam(r, "limit", 200, 5000)
	set := s.Engine.Intel()
	type row struct {
		intelfeed.Sourced
		AppliedTo []string `json:"applied_to"`
	}
	out := []row{}
	total := 0
	for _, it := range items {
		if !strings.EqualFold(it.Threat, name) {
			continue
		}
		total++
		if len(out) < limit {
			sc := set.Scopes(it.Type, it.Value, it.Threat)
			if sc == nil {
				sc = []string{}
			}
			out = append(out, row{Sourced: it, AppliedTo: sc})
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Seen.After(out[j].Seen) })
	writeJSON(w, 200, map[string]any{"indicators": out, "total": total})
	return nil
}

// POST /intel/apply {threats:[…], feed?, all?, tenant_ids:[] (empty = all clients), ttl_days?, automatic?}
func (s *Server) applyThreats(w http.ResponseWriter, r *http.Request, rc *reqCtx) error {
	if err := providerOnly(rc); err != nil {
		return err
	}
	var b struct {
		Threats   []string `json:"threats"`
		Feed      string   `json:"feed"`
		All       bool     `json:"all"`
		TenantIDs []string `json:"tenant_ids"`
		TTLDays   int      `json:"ttl_days"`
		Automatic bool     `json:"automatic"`
	}
	if err := decode(r, &b); err != nil {
		return err
	}
	if len(b.Threats) == 0 && !b.All || len(b.Threats) > 500 || len(b.TenantIDs) > 500 {
		return errf(400, "choose up to 500 threats to apply")
	}
	if b.All && b.Feed == "" {
		return errf(400, "applying everything needs a feed")
	}
	if b.TTLDays < 0 || b.TTLDays > 365 {
		return errf(400, "indicators expire after 1 to 365 days")
	}
	if err := withinReach(rc, b.TenantIDs); err != nil {
		return err
	}
	if b.Automatic && !rc.MS.All {
		return errf(403, "only staff with access to every client can apply threats automatically")
	}
	if err := s.checkTenants(r.Context(), b.TenantIDs); err != nil {
		return err
	}
	want := map[string]bool{}
	for _, t := range b.Threats {
		want[strings.ToLower(t)] = true
	}
	s.feedMu.Lock()
	cfg := s.loadFeeds(r.Context())
	s.feedMu.Unlock()
	byFeed := map[string][]intelfeed.Item{}
	count := 0
	for _, f := range cfg.feeds() {
		if b.Feed != "" && f.ID != b.Feed {
			continue
		}
		st := s.staged(r.Context(), f.ID)
		if st == nil {
			continue
		}
		for _, it := range st.Items {
			if b.All || want[strings.ToLower(it.Threat)] {
				byFeed[f.ID] = append(byFeed[f.ID], it)
				count++
			}
		}
	}
	if count == 0 && !b.Automatic {
		return errf(400, "nothing staged for that; pull the feed first")
	}
	scopes := max(1, len(b.TenantIDs))
	apply := func(ctx context.Context) (int, error) {
		n := 0
		for id, items := range byFeed {
			f, _ := cfg.feed(id)
			ttl := firstPositive(b.TTLDays, cfg.sub(f).TTLDays, f.TTLDays)
			k, err := s.applyItems(ctx, f, items, b.TenantIDs, ttl)
			n += k
			if err != nil {
				return n, err
			}
		}
		return n, s.ReloadIntel(ctx)
	}
	if b.Automatic {
		if _, err := s.updateFeeds(r.Context(), func(c *feedConfig) error {
			for _, t := range b.Threats {
				at := autoThreat{Threat: t, TenantIDs: b.TenantIDs, TTLDays: b.TTLDays, By: rc.P.Email, At: time.Now().UTC()}
				if cur := c.auto(t); cur != nil {
					*cur = at
				} else {
					c.AutoThreats = append(c.AutoThreats, at)
				}
			}
			return nil
		}); err != nil {
			return err
		}
	}
	detail := fmt.Sprintf("%d indicators for %s to clients=%s automatic=%v", count, strings.Join(b.Threats, ", "), scopeText(b.TenantIDs), b.Automatic)
	if b.All {
		detail = fmt.Sprintf("all %d indicators from %s to clients=%s", count, b.Feed, scopeText(b.TenantIDs))
	}
	s.audit(r, rc, "", "apply", "intel", "", detail)
	// big batches finish in the background so the request doesn't time out
	if count*scopes > 5000 {
		go func() {
			ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 30*time.Minute)
			defer cancel()
			if n, err := apply(ctx); err != nil {
				slog.Error("applying threat intel failed", "applied", n, "err", err)
			}
		}()
		writeJSON(w, 202, map[string]any{"applying": count * scopes, "background": true})
		return nil
	}
	n, err := apply(r.Context())
	if err != nil {
		return err
	}
	writeJSON(w, 200, map[string]any{"applied": n})
	return nil
}

// POST /intel/withdraw {threat, tenant_ids?, stop_automatic?}: remove a threat's
// active indicators (everywhere, or from chosen clients) and stop applying it.
func (s *Server) withdrawThreat(w http.ResponseWriter, r *http.Request, rc *reqCtx) error {
	if err := providerOnly(rc); err != nil {
		return err
	}
	var b struct {
		Threat    string   `json:"threat"`
		TenantIDs []string `json:"tenant_ids"`
		OnlyAuto  bool     `json:"only_automatic"`
	}
	if err := decode(r, &b); err != nil {
		return err
	}
	if b.Threat == "" {
		return errf(400, "threat is required")
	}
	if err := withinReach(rc, b.TenantIDs); err != nil {
		return err
	}
	if rc.MS.All {
		if _, err := s.updateFeeds(r.Context(), func(c *feedConfig) error {
			c.AutoThreats = slices.DeleteFunc(c.AutoThreats, func(a autoThreat) bool { return strings.EqualFold(a.Threat, b.Threat) })
			return nil
		}); err != nil {
			return err
		}
	}
	removed := 0
	if !b.OnlyAuto {
		inds, err := s.Meta.ListIndicators(r.Context(), meta.AllScope, 0)
		if err != nil {
			return err
		}
		for _, i := range inds {
			if !strings.EqualFold(i.Threat, b.Threat) || len(b.TenantIDs) > 0 && !slices.Contains(b.TenantIDs, i.TenantID) {
				continue
			}
			if err := s.Meta.DeleteIndicator(r.Context(), meta.AllScope, i.ID); err == nil {
				removed++
			}
		}
		if err := s.ReloadIntel(r.Context()); err != nil {
			return err
		}
	}
	s.audit(r, rc, "", "withdraw", "intel", "", fmt.Sprintf("%s: %d indicators, clients=%s", b.Threat, removed, scopeText(b.TenantIDs)))
	writeJSON(w, 200, map[string]any{"removed": removed})
	return nil
}
