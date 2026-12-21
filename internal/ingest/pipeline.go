// Package ingest is the server-side event pipeline:
//
//	raw (collector/HTTP/syslog) ─► parse ─► enrich ─┬─► batch writer ─► EventStore
//	normalized (connectors) ───────────► enrich ────┴─► detection ─► correlation ─► alerts/incidents/notify
package ingest

import (
	"context"
	"errors"
	"hash/fnv"
	"log/slog"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/bhd-cap/logged/internal/correlate"
	"github.com/bhd-cap/logged/internal/detect"
	"github.com/bhd-cap/logged/internal/geo"
	"github.com/bhd-cap/logged/internal/meta"
	"github.com/bhd-cap/logged/internal/parse"
	"github.com/bhd-cap/logged/internal/schema"
	"github.com/bhd-cap/logged/internal/store"
)

// ErrBackpressure means the store queue is full; clients should retry later (HTTP 503).
var ErrBackpressure = errors.New("ingest: queue full, retry later")

// DefaultRetentionDays applies when a tenant has none configured (13 months).
const DefaultRetentionDays = 395

// Stats are pipeline counters.
type Stats struct {
	Received      atomic.Uint64
	Stored        atomic.Uint64
	StoreErrors   atomic.Uint64
	Dropped       atomic.Uint64
	DetectDropped atomic.Uint64
	Detections    atomic.Uint64
	Alerts        atomic.Uint64
	Batches       atomic.Uint64
}

// Pipeline wires the components together.
type Pipeline struct {
	Parser     *parse.Parser
	Store      store.EventStore
	Engine     *detect.Engine
	Correlator *correlate.Correlator
	Meta       *meta.Meta
	Geo        *geo.DB
	// GeoFallback resolves a country when no GeoIP database is loaded (demo mode).
	GeoFallback func(ip string) string
	Stats       Stats

	BatchSize     int
	FlushInterval time.Duration
	Workers       int

	toStore  chan schema.Event
	toDetect []chan schema.Event
	toCorr   chan detect.Detection

	retMu     sync.RWMutex
	retention map[string]int
	tenants   map[string]bool
	networks  map[string][]*net.IPNet

	epsMu  sync.Mutex
	epsWin map[string]*rate
}

// rate is a 60-second ring of per-second counts.
type rate struct {
	secs   [60]int64
	counts [60]uint64
}

// New builds a pipeline.
func New(p *parse.Parser, st store.EventStore, eng *detect.Engine, corr *correlate.Correlator, m *meta.Meta) *Pipeline {
	return &Pipeline{Parser: p, Store: st, Engine: eng, Correlator: corr, Meta: m, BatchSize: 5000, FlushInterval: time.Second,
		Workers: 2, retention: map[string]int{}, tenants: map[string]bool{}, epsWin: map[string]*rate{}}
}

// Start launches workers; they stop when ctx is cancelled (after a final flush).
func (p *Pipeline) Start(ctx context.Context) *sync.WaitGroup {
	p.toStore = make(chan schema.Event, 200_000)
	p.toCorr = make(chan detect.Detection, 20_000)
	if p.Workers < 1 {
		p.Workers = 1
	}
	p.toDetect = make([]chan schema.Event, p.Workers)
	for i := range p.toDetect {
		p.toDetect[i] = make(chan schema.Event, 100_000)
	}
	p.refreshTenants(ctx)
	wg := &sync.WaitGroup{}
	wg.Add(1)
	go func() { defer wg.Done(); p.writer(ctx) }()
	for i := range p.toDetect {
		ch := p.toDetect[i]
		wg.Add(1)
		go func() { defer wg.Done(); p.detector(ctx, ch) }()
	}
	wg.Add(1)
	go func() { defer wg.Done(); p.correlator(ctx) }()
	wg.Add(1)
	go func() { defer wg.Done(); p.housekeeping(ctx) }()
	return wg
}

// KnownTenant reports whether a tenant exists (refreshed every minute).
func (p *Pipeline) KnownTenant(id string) bool {
	p.retMu.RLock()
	defer p.retMu.RUnlock()
	return p.tenants[id]
}

func (p *Pipeline) refreshTenants(ctx context.Context) {
	if p.Meta == nil {
		return
	}
	ts, err := p.Meta.ListTenants(ctx, meta.AllScope)
	if err != nil {
		slog.Warn("ingest: tenant refresh failed", "err", err)
		return
	}
	ret := make(map[string]int, len(ts))
	known := make(map[string]bool, len(ts))
	nets := make(map[string][]*net.IPNet, len(ts))
	for _, t := range ts {
		ret[t.ID] = t.RetentionDays
		known[t.ID] = t.Status != "suspended"
		for _, c := range t.Networks {
			if !strings.Contains(c, "/") {
				if strings.Contains(c, ":") {
					c += "/128"
				} else {
					c += "/32"
				}
			}
			if _, n, err := net.ParseCIDR(c); err == nil {
				nets[t.ID] = append(nets[t.ID], n)
			}
		}
	}
	p.retMu.Lock()
	p.retention, p.tenants, p.networks = ret, known, nets
	p.retMu.Unlock()
}

// RefreshTenants forces a reload (after tenant changes).
func (p *Pipeline) RefreshTenants(ctx context.Context) { p.refreshTenants(ctx) }

func (p *Pipeline) retentionFor(t string) uint16 {
	p.retMu.RLock()
	d := p.retention[t]
	p.retMu.RUnlock()
	if d <= 0 {
		d = DefaultRetentionDays
	}
	return uint16(min(d, 3650))
}

// SubmitRaw parses and enqueues raw lines for one tenant.
func (p *Pipeline) SubmitRaw(tenant, collectorID string, raws []schema.RawEvent) (int, error) {
	if len(p.toStore)+len(raws) > cap(p.toStore) {
		p.Stats.Dropped.Add(uint64(len(raws)))
		return 0, ErrBackpressure
	}
	n := 0
	for i := range raws {
		ev := p.Parser.Parse(raws[i])
		ev.TenantID = tenant
		ev.CollectorID = collectorID
		p.enqueue(&ev)
		n++
	}
	return n, nil
}

// SubmitEvents enqueues already-normalized events (connectors, API push).
func (p *Pipeline) SubmitEvents(tenant string, evs []schema.Event) (int, error) {
	if len(p.toStore)+len(evs) > cap(p.toStore) {
		p.Stats.Dropped.Add(uint64(len(evs)))
		return 0, ErrBackpressure
	}
	now := time.Now().UTC()
	for i := range evs {
		ev := evs[i]
		if tenant != "" {
			ev.TenantID = tenant
		}
		if ev.ID == "" {
			ev.ID = schema.NewID()
		}
		if ev.Timestamp.IsZero() {
			ev.Timestamp = now
		}
		ev.IngestTime = now
		if ev.Category == "" {
			ev.Category = schema.CatOther
		}
		if ev.Outcome == "" {
			ev.Outcome = schema.OutcomeUnknown
		}
		if ev.Severity == 0 {
			ev.Severity = schema.SevInfo
		}
		ev.ComputeDirection()
		p.enqueue(&ev)
	}
	return len(evs), nil
}

func (p *Pipeline) enqueue(ev *schema.Event) {
	p.enrich(ev)
	p.Stats.Received.Add(1)
	p.countEPS(ev.TenantID)
	select {
	case p.toStore <- *ev:
	default:
		p.Stats.Dropped.Add(1)
		return
	}
	ch := p.toDetect[partition(ev.TenantID, len(p.toDetect))]
	select {
	case ch <- *ev:
	default:
		p.Stats.DetectDropped.Add(1)
	}
}

func partition(tenant string, n int) int {
	if n <= 1 {
		return 0
	}
	h := fnv.New32a()
	h.Write([]byte(tenant))
	return int(h.Sum32() % uint32(n))
}

// enrich adds retention, direction (with owned networks), geo, threat-intel
// and CVE tags, and DNS features.
func (p *Pipeline) enrich(ev *schema.Event) {
	ev.RetentionDays = p.retentionFor(ev.TenantID)
	p.retMu.RLock()
	owned := p.networks[ev.TenantID]
	p.retMu.RUnlock()
	if len(owned) > 0 && ev.SrcIP != "" && ev.DstIP != "" {
		ev.Direction = ""
		ev.ComputeDirectionWith(func(ip string) bool {
			if schema.IsPrivateIP(ip) {
				return true
			}
			a := net.ParseIP(ip)
			for _, n := range owned {
				if a != nil && n.Contains(a) {
					return true
				}
			}
			return false
		})
	}
	if p.Geo != nil {
		if ev.SrcIP != "" && ev.SrcCountry == "" && !schema.IsPrivateIP(ev.SrcIP) {
			if l, ok := p.Geo.Lookup(ev.SrcIP); ok {
				ev.SrcCountry = l.Country
				if ev.Category == schema.CatAuthentication && l.HasGeo && ev.Attrs["geo_lat"] == "" {
					ev.SetAttr("geo_lat", strconv.FormatFloat(l.Lat, 'f', 4, 64))
					ev.SetAttr("geo_lon", strconv.FormatFloat(l.Lon, 'f', 4, 64))
					ev.SetAttr("geo_city", l.City)
				}
			}
		}
		if ev.DstIP != "" && ev.DstCountry == "" && !schema.IsPrivateIP(ev.DstIP) {
			if l, ok := p.Geo.Lookup(ev.DstIP); ok {
				ev.DstCountry = l.Country
			}
		}
	}
	if p.Geo == nil && p.GeoFallback != nil {
		if ev.SrcCountry == "" && ev.SrcIP != "" && !schema.IsPrivateIP(ev.SrcIP) {
			ev.SrcCountry = p.GeoFallback(ev.SrcIP)
		}
		if ev.DstCountry == "" && ev.DstIP != "" && !schema.IsPrivateIP(ev.DstIP) {
			ev.DstCountry = p.GeoFallback(ev.DstIP)
		}
	}
	// what it matched on threat-intel lists and the CVEs it names, for rules and search
	if p.Engine != nil {
		p.Engine.Intel().Tag(ev)
	}
	detect.TagCVEs(ev)
	if ev.Category == schema.CatDNS && ev.Domain != "" && ev.Attrs["dns_entropy"] == "" {
		base, ml, ent := detect.DNSFeatures(ev.Domain)
		if base != "" {
			ev.SetAttr("dns_base_domain", base)
			ev.SetAttr("dns_label_len", strconv.Itoa(ml))
			ev.SetAttr("dns_entropy", strconv.FormatFloat(ent, 'f', 2, 64))
		}
	}
}

func (p *Pipeline) countEPS(tenant string) {
	now := time.Now().Unix()
	i := now % 60
	p.epsMu.Lock()
	r := p.epsWin[tenant]
	if r == nil {
		r = &rate{}
		p.epsWin[tenant] = r
	}
	if r.secs[i] != now {
		r.secs[i], r.counts[i] = now, 0
	}
	r.counts[i]++
	p.epsMu.Unlock()
}

// EPS returns events per second per tenant over the last 60 seconds.
func (p *Pipeline) EPS() map[string]float64 {
	now := time.Now().Unix()
	p.epsMu.Lock()
	defer p.epsMu.Unlock()
	out := make(map[string]float64, len(p.epsWin))
	for t, r := range p.epsWin {
		var n uint64
		for i := range r.secs {
			if now-r.secs[i] < 60 {
				n += r.counts[i]
			}
		}
		out[t] = float64(n) / 60
	}
	return out
}

// QueueDepth returns current queue lengths (store, detect, correlate).
func (p *Pipeline) QueueDepth() (int, int, int) {
	d := 0
	for _, c := range p.toDetect {
		d += len(c)
	}
	return len(p.toStore), d, len(p.toCorr)
}

func (p *Pipeline) writer(ctx context.Context) {
	batch := make([]schema.Event, 0, p.BatchSize)
	tick := time.NewTicker(p.FlushInterval)
	defer tick.Stop()
	flush := func() {
		if len(batch) == 0 {
			return
		}
		var err error
		for attempt := 0; attempt < 4; attempt++ {
			cctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			err = p.Store.Insert(cctx, batch)
			cancel()
			if err == nil {
				break
			}
			time.Sleep(time.Duration(attempt+1) * 500 * time.Millisecond)
		}
		if err != nil {
			p.Stats.StoreErrors.Add(uint64(len(batch)))
			slog.Error("ingest: store insert failed, batch dropped", "events", len(batch), "err", err)
		} else {
			p.Stats.Stored.Add(uint64(len(batch)))
			p.Stats.Batches.Add(1)
		}
		batch = batch[:0]
	}
	for {
		select {
		case ev := <-p.toStore:
			batch = append(batch, ev)
			if len(batch) >= p.BatchSize {
				flush()
			}
		case <-tick.C:
			flush()
		case <-ctx.Done():
			for {
				select {
				case ev := <-p.toStore:
					batch = append(batch, ev)
					if len(batch) >= p.BatchSize {
						flush()
					}
				default:
					flush()
					return
				}
			}
		}
	}
}

func (p *Pipeline) detector(ctx context.Context, ch chan schema.Event) {
	for {
		select {
		case ev := <-ch:
			for _, d := range p.Engine.Process(&ev) {
				p.Stats.Detections.Add(1)
				select {
				case p.toCorr <- d:
				default:
					slog.Warn("ingest: correlation queue full, detection dropped", "rule", d.RuleID)
				}
			}
		case <-ctx.Done():
			return
		}
	}
}

func (p *Pipeline) correlator(ctx context.Context) {
	for {
		select {
		case d := <-p.toCorr:
			p.handleDetection(d)
		case <-ctx.Done():
			for {
				select {
				case d := <-p.toCorr:
					p.handleDetection(d)
				default:
					return
				}
			}
		}
	}
}

func (p *Pipeline) handleDetection(d detect.Detection) {
	if p.Correlator == nil {
		return
	}
	cctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if _, _, err := p.Correlator.Handle(cctx, d); err != nil {
		slog.Error("ingest: correlation failed", "rule", d.RuleID, "err", err)
		return
	}
	p.Stats.Alerts.Add(1)
}

// SubmitDetection feeds an externally produced detection (scheduled rules).
func (p *Pipeline) SubmitDetection(d detect.Detection) {
	select {
	case p.toCorr <- d:
	default:
	}
}

func (p *Pipeline) housekeeping(ctx context.Context) {
	tenants := time.NewTicker(time.Minute)
	sched := time.NewTicker(time.Minute)
	defer tenants.Stop()
	defer sched.Stop()
	for {
		select {
		case <-tenants.C:
			p.refreshTenants(ctx)
		case now := <-sched.C:
			for _, d := range p.Engine.RunScheduled(ctx, p.Store, now.UTC(), false) {
				p.SubmitDetection(d)
			}
		case <-ctx.Done():
			return
		}
	}
}
