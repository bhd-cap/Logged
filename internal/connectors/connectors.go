// Package connectors pulls security data from cloud APIs on a schedule.
//
// A connector is either tenant-scoped (TenantID set: everything goes to that
// tenant) or provider-level (TenantID ""): one MSP API credential covers many
// clients, and each event's external organization (Huntress org, SentinelOne
// site, NinjaOne organization, Zabbix tag, Harmony scope) is routed through
// the connector's TenantMap. Unmapped organizations are recorded so an admin
// can map them in the UI; their events are not stored.
package connectors

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/bhd-cap/logged/internal/meta"
	"github.com/bhd-cap/logged/internal/parse"
	"github.com/bhd-cap/logged/internal/schema"
)

// Attribute keys connectors set for routing.
const (
	AttrOrgID   = "_org_id"
	AttrOrgName = "_org_name"
)

// Field describes a configuration field for the UI.
type Field struct {
	Key      string `json:"key"`
	Label    string `json:"label"`
	Secret   bool   `json:"secret"`
	Required bool   `json:"required"`
	Default  string `json:"default,omitempty"`
	Help     string `json:"help,omitempty"`
}

// Spec registers a connector type.
type Spec struct {
	Type        string        `json:"type"`
	Name        string        `json:"name"`
	Vendor      string        `json:"vendor"`
	Category    string        `json:"category"` // edr, mdr, rmm, email, identity, monitoring, generic
	Description string        `json:"description"`
	MultiTenant bool          `json:"multi_tenant"` // supports provider-level + tenant map
	OrgLabel    string        `json:"org_label,omitempty"`
	Fields      []Field       `json:"fields"`
	Permissions []string      `json:"permissions,omitempty"`
	DefaultSec  int           `json:"default_interval_sec"`
	New         func() Puller `json:"-"`
}

// Puller fetches new data since the checkpoint.
type Puller interface {
	Pull(ctx context.Context, rc *Run) error
}

// Run is the per-execution context passed to a Puller.
type Run struct {
	Conn       *meta.Connector
	Secrets    map[string]string
	HTTP       *http.Client
	Parser     *parse.Parser
	Checkpoint string // read: previous; write: new checkpoint
	Count      int
	emit       func(tenant string, evs []schema.Event) error
	identities func(ctx context.Context, tenant, source, directory string, ids []meta.Identity) error
	unmapped   map[string]string
	now        time.Time
}

// Config returns a non-secret config value with a default.
func (r *Run) Config(k, def string) string {
	if v := strings.TrimSpace(r.Conn.Config[k]); v != "" {
		return v
	}
	return def
}

// Secret returns a secret value.
func (r *Run) Secret(k string) string { return r.Secrets[k] }

// Now is the run start time.
func (r *Run) Now() time.Time { return r.now }

// SyncDirectory hands a complete account list for one directory to Logged
// (tenant-scoped connectors only). Accounts not listed are removed.
func (r *Run) SyncDirectory(ctx context.Context, source, directory string, ids []meta.Identity) error {
	if r.Conn.TenantID == "" {
		return errors.New("directory sync needs a connector for one client")
	}
	if r.identities == nil {
		return nil
	}
	return r.identities(ctx, r.Conn.TenantID, source, directory, ids)
}

// Emit routes and submits events. Events for provider-level connectors must carry AttrOrgID.
func (r *Run) Emit(evs []schema.Event) error {
	if len(evs) == 0 {
		return nil
	}
	byTenant := map[string][]schema.Event{}
	for i := range evs {
		ev := evs[i]
		tenant := r.Conn.TenantID
		org := ev.Attrs[AttrOrgID]
		if tenant == "" {
			tenant = r.Conn.TenantMap[org]
			if tenant == "" {
				if org != "" && len(r.unmapped) < 500 {
					r.unmapped[org] = firstNonEmpty(ev.Attrs[AttrOrgName], r.unmapped[org], org)
				}
				continue
			}
		}
		if org != "" {
			ev.SetAttr("org_id", org)
			ev.SetAttr("org_name", ev.Attrs[AttrOrgName])
		}
		delete(ev.Attrs, AttrOrgID)
		delete(ev.Attrs, AttrOrgName)
		ev.SetAttr("connector_id", r.Conn.ID)
		byTenant[tenant] = append(byTenant[tenant], ev)
	}
	for t, list := range byTenant {
		if err := r.emit(t, list); err != nil {
			return err
		}
		r.Count += len(list)
	}
	return nil
}

var (
	regMu    sync.RWMutex
	registry = map[string]Spec{}
)

// Register adds a connector type.
func Register(s Spec) {
	regMu.Lock()
	defer regMu.Unlock()
	registry[s.Type] = s
}

// Specs returns all registered connector types.
func Specs() []Spec {
	regMu.RLock()
	defer regMu.RUnlock()
	out := make([]Spec, 0, len(registry))
	for _, s := range registry {
		out = append(out, s)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// Lookup returns a spec by type.
func Lookup(t string) (Spec, bool) {
	regMu.RLock()
	defer regMu.RUnlock()
	s, ok := registry[t]
	return s, ok
}

// ---------------------------------------------------------------------------
// Scheduler

// Submitter receives normalized events (the ingest pipeline).
type Submitter func(tenant string, evs []schema.Event) (int, error)

// Scheduler runs enabled connectors at their interval.
type Scheduler struct {
	Meta   *meta.Meta
	Submit Submitter
	Parser *parse.Parser
	HTTP   *http.Client
	// Global defaults for provider apps (e.g. the MSSP's multi-tenant Entra
	// app). Change them with SetDefaults once the scheduler runs.
	Defaults map[string]map[string]string
	// Identities receives directory syncs (Entra users and admin roles).
	Identities func(ctx context.Context, tenant, source, directory string, ids []meta.Identity) error
	defMu      sync.RWMutex

	mu      sync.Mutex
	running map[string]bool
	trigger chan string
}

// NewScheduler creates a scheduler.
func NewScheduler(m *meta.Meta, submit Submitter, p *parse.Parser) *Scheduler {
	return &Scheduler{Meta: m, Submit: submit, Parser: p, HTTP: &http.Client{Timeout: 60 * time.Second},
		running: map[string]bool{}, trigger: make(chan string, 64), Defaults: map[string]map[string]string{}}
}

// SetDefaults replaces a connector type's default credentials.
func (s *Scheduler) SetDefaults(typ string, v map[string]string) {
	s.defMu.Lock()
	defer s.defMu.Unlock()
	if v == nil {
		delete(s.Defaults, typ)
		return
	}
	s.Defaults[typ] = v
}

// RunNow queues an immediate run.
func (s *Scheduler) RunNow(id string) {
	select {
	case s.trigger <- id:
	default:
	}
}

// Start runs until ctx is done.
func (s *Scheduler) Start(ctx context.Context) {
	tick := time.NewTicker(15 * time.Second)
	defer tick.Stop()
	s.sweep(ctx, "")
	for {
		select {
		case <-tick.C:
			s.sweep(ctx, "")
		case id := <-s.trigger:
			s.sweep(ctx, id)
		case <-ctx.Done():
			return
		}
	}
}

func (s *Scheduler) sweep(ctx context.Context, force string) {
	conns, err := s.Meta.ListConnectors(ctx, meta.AllScope)
	if err != nil {
		slog.Warn("connectors: list failed", "err", err)
		return
	}
	now := time.Now().UTC()
	for i := range conns {
		c := conns[i]
		due := c.Enabled && now.Sub(c.LastRun) >= time.Duration(c.IntervalSec)*time.Second
		if c.ID != force && !due {
			continue
		}
		s.mu.Lock()
		if s.running[c.ID] {
			s.mu.Unlock()
			continue
		}
		s.running[c.ID] = true
		s.mu.Unlock()
		go func() {
			defer func() {
				s.mu.Lock()
				delete(s.running, c.ID)
				s.mu.Unlock()
			}()
			s.RunOnce(ctx, &c)
		}()
	}
}

// RunOnce executes one connector synchronously and persists its status.
func (s *Scheduler) RunOnce(ctx context.Context, c *meta.Connector) error {
	spec, ok := Lookup(c.Type)
	if !ok {
		return fmt.Errorf("unknown connector type %q", c.Type)
	}
	secrets, err := s.Meta.ConnectorSecrets(c)
	if err != nil {
		return err
	}
	s.defMu.RLock()
	for k, v := range s.Defaults[c.Type] {
		if secrets[k] == "" && c.Config[k] == "" {
			secrets[k] = v
		}
	}
	s.defMu.RUnlock()
	rc := &Run{Conn: c, Secrets: secrets, HTTP: s.HTTP, Parser: s.Parser, Checkpoint: c.Checkpoint, unmapped: map[string]string{}, now: time.Now().UTC(),
		emit:       func(t string, evs []schema.Event) error { _, err := s.Submit(t, evs); return err },
		identities: s.Identities}
	cctx, cancel := context.WithTimeout(ctx, 10*time.Minute)
	defer cancel()
	err = spec.New().Pull(cctx, rc)
	// Persist status on a fresh copy (config may have been edited meanwhile).
	cur, gerr := s.Meta.GetConnector(ctx, meta.AllScope, c.ID)
	if gerr != nil {
		return errors.Join(err, gerr)
	}
	cur.LastRun = rc.now
	cur.LastCount = rc.Count
	cur.TotalCount += uint64(rc.Count)
	if rc.Checkpoint != "" {
		cur.Checkpoint = rc.Checkpoint
	}
	if len(rc.unmapped) > 0 {
		if cur.UnmappedOrgs == nil {
			cur.UnmappedOrgs = map[string]string{}
		}
		for k, v := range rc.unmapped {
			cur.UnmappedOrgs[k] = v
		}
	}
	for k := range cur.UnmappedOrgs {
		if _, mapped := cur.TenantMap[k]; mapped {
			delete(cur.UnmappedOrgs, k)
		}
	}
	if err != nil {
		cur.LastError = truncate(err.Error(), 500)
		slog.Warn("connector run failed", "type", c.Type, "name", c.Name, "err", err)
	} else {
		cur.LastError = ""
		cur.LastSuccess = rc.now
	}
	if perr := s.Meta.PutConnector(ctx, cur); perr != nil {
		return errors.Join(err, perr)
	}
	return err
}

// ---------------------------------------------------------------------------
// HTTP helpers shared by connectors

// HTTPError carries a status and a (truncated) body.
type HTTPError struct {
	Status int
	Body   string
}

func (e *HTTPError) Error() string { return fmt.Sprintf("HTTP %d: %s", e.Status, e.Body) }

func doJSON(ctx context.Context, hc *http.Client, method, url string, hdr map[string]string, body any, out any) error {
	_, err := doJSONH(ctx, hc, method, url, hdr, body, out)
	return err
}

// doJSONH is doJSON that also returns the response headers (Link paging).
func doJSONH(ctx context.Context, hc *http.Client, method, url string, hdr map[string]string, body any, out any) (http.Header, error) {
	var rdr io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		rdr = bytes.NewReader(b)
	}
	var lastErr error
	for attempt := 0; attempt < 3; attempt++ {
		if rdr != nil {
			if s, ok := rdr.(io.Seeker); ok {
				_, _ = s.Seek(0, io.SeekStart)
			}
		}
		req, err := http.NewRequestWithContext(ctx, method, url, rdr)
		if err != nil {
			return nil, err
		}
		req.Header.Set("Accept", "application/json")
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		req.Header.Set("User-Agent", "Logged-Connector/1.0")
		for k, v := range hdr {
			req.Header.Set(k, v)
		}
		resp, err := hc.Do(req)
		if err != nil {
			lastErr = err
			time.Sleep(time.Duration(attempt+1) * time.Second)
			continue
		}
		b, err := io.ReadAll(io.LimitReader(resp.Body, 64<<20))
		resp.Body.Close()
		if err != nil {
			return nil, err
		}
		if resp.StatusCode == 429 || resp.StatusCode >= 500 {
			lastErr = &HTTPError{resp.StatusCode, truncate(string(b), 300)}
			wait := time.Duration(attempt+1) * 2 * time.Second
			if ra := resp.Header.Get("Retry-After"); ra != "" {
				if d, err := time.ParseDuration(ra + "s"); err == nil && d < time.Minute {
					wait = d
				}
			}
			select {
			case <-time.After(wait):
			case <-ctx.Done():
				return nil, ctx.Err()
			}
			continue
		}
		if resp.StatusCode >= 300 {
			return resp.Header, &HTTPError{resp.StatusCode, truncate(string(b), 300)}
		}
		if out == nil || len(b) == 0 {
			return resp.Header, nil
		}
		dec := json.NewDecoder(bytes.NewReader(b))
		dec.UseNumber()
		return resp.Header, dec.Decode(out)
	}
	return nil, lastErr
}

func truncate(s string, n int) string {
	if len(s) > n {
		return s[:n] + "…"
	}
	return s
}

func firstNonEmpty(v ...string) string {
	for _, s := range v {
		if s != "" {
			return s
		}
	}
	return ""
}

// str extracts a string from a decoded JSON value by dotted path.
func str(m map[string]any, path string) string {
	var cur any = m
	for _, p := range strings.Split(path, ".") {
		mm, ok := cur.(map[string]any)
		if !ok {
			return ""
		}
		cur = mm[p]
	}
	switch v := cur.(type) {
	case nil:
		return ""
	case string:
		return v
	case json.Number:
		return v.String()
	case bool:
		if v {
			return "true"
		}
		return "false"
	case float64:
		return fmt.Sprint(v)
	default:
		b, _ := json.Marshal(v)
		return string(b)
	}
}

func list(m map[string]any, path string) []any {
	var cur any = m
	for _, p := range strings.Split(path, ".") {
		mm, ok := cur.(map[string]any)
		if !ok {
			return nil
		}
		cur = mm[p]
	}
	l, _ := cur.([]any)
	return l
}

func obj(v any) map[string]any {
	m, _ := v.(map[string]any)
	return m
}

func rawJSON(v any) string {
	b, _ := json.Marshal(v)
	if len(b) > 16384 {
		b = b[:16384]
	}
	return string(b)
}

func parseTime(s string) time.Time {
	for _, l := range []string{time.RFC3339Nano, "2006-01-02T15:04:05.999999Z", "2006-01-02T15:04:05Z0700", "2006-01-02 15:04:05"} {
		if t, err := time.Parse(l, s); err == nil {
			return t.UTC()
		}
	}
	return time.Time{}
}
