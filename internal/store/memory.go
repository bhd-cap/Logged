package store

import (
	"context"
	"math"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/bhd-cap/logged/internal/query"
	"github.com/bhd-cap/logged/internal/schema"
)

// Memory is a bounded in-process EventStore for demo mode and tests.
type Memory struct {
	mu       sync.RWMutex
	byTenant map[string][]*schema.Event
	total    int
	max      int
}

// NewMemory creates a store holding at most max events (oldest evicted first).
func NewMemory(max int) *Memory {
	if max <= 0 {
		max = 500_000
	}
	return &Memory{byTenant: map[string][]*schema.Event{}, max: max}
}

func (m *Memory) Insert(_ context.Context, events []schema.Event) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for i := range events {
		e := events[i]
		m.byTenant[e.TenantID] = append(m.byTenant[e.TenantID], &e)
		m.total++
	}
	if m.total > m.max {
		m.evictLocked(m.total - m.max + m.max/20)
	}
	return nil
}

// evictLocked drops the n oldest-inserted events, taking from the largest tenants first.
func (m *Memory) evictLocked(n int) {
	for n > 0 && m.total > 0 {
		var big string
		for t, evs := range m.byTenant {
			if big == "" || len(evs) > len(m.byTenant[big]) {
				big = t
			}
		}
		evs := m.byTenant[big]
		k := min(n, max(1, len(evs)/10))
		m.byTenant[big] = append([]*schema.Event(nil), evs[k:]...)
		m.total -= k
		n -= k
	}
}

// Purge removes events older than their retention (called periodically in demo mode).
func (m *Memory) Purge(now time.Time) int {
	m.mu.Lock()
	defer m.mu.Unlock()
	removed := 0
	for t, evs := range m.byTenant {
		keep := evs[:0]
		for _, e := range evs {
			days := int(e.RetentionDays)
			if days == 0 {
				days = 395
			}
			if now.Sub(e.Timestamp) > time.Duration(days)*24*time.Hour {
				removed++
				continue
			}
			keep = append(keep, e)
		}
		m.byTenant[t] = keep
	}
	m.total -= removed
	return removed
}

// Len returns the number of stored events.
func (m *Memory) Len() int {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.total
}

func (m *Memory) scan(s Scope, filter *query.Node, fn func(e *schema.Event)) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if filter == nil {
		filter = query.True()
	}
	visit := func(evs []*schema.Event) {
		for _, e := range evs {
			if !s.From.IsZero() && e.Timestamp.Before(s.From) {
				continue
			}
			if !s.To.IsZero() && !e.Timestamp.Before(s.To) {
				continue
			}
			if filter.Match(e) {
				fn(e)
			}
		}
	}
	if s.AllTenants {
		for _, evs := range m.byTenant {
			visit(evs)
		}
		return
	}
	for _, t := range s.Tenants {
		visit(m.byTenant[t])
	}
}

func (m *Memory) Search(_ context.Context, r SearchRequest) (*SearchResult, error) {
	start := time.Now()
	limit := clampLimit(r.Limit, DefaultLimit, MaxLimit)
	var hits []*schema.Event
	m.scan(r.Scope, r.Filter, func(e *schema.Event) { hits = append(hits, e) })
	keys := r.Sort
	if len(keys) == 0 {
		keys = []query.SortKey{{Field: "ts", Desc: true}}
	}
	sort.SliceStable(hits, func(i, j int) bool {
		for _, k := range keys {
			if k.Field == "ts" {
				if hits[i].Timestamp.Equal(hits[j].Timestamp) {
					continue
				}
				if k.Desc {
					return hits[i].Timestamp.After(hits[j].Timestamp)
				}
				return hits[i].Timestamp.Before(hits[j].Timestamp)
			}
			if schema.NumericColumns[k.Field] {
				a, _ := hits[i].GetNum(k.Field)
				b, _ := hits[j].GetNum(k.Field)
				if a == b {
					continue
				}
				if k.Desc {
					return a > b
				}
				return a < b
			}
			a, _ := hits[i].Get(k.Field)
			b, _ := hits[j].Get(k.Field)
			if a == b {
				continue
			}
			if k.Desc {
				return a > b
			}
			return a < b
		}
		return false
	})
	res := &SearchResult{Total: uint64(len(hits))}
	if r.Offset < len(hits) {
		end := min(len(hits), r.Offset+limit)
		for _, e := range hits[r.Offset:end] {
			res.Events = append(res.Events, *e)
		}
	}
	res.TookMs = time.Since(start).Milliseconds()
	return res, nil
}

type aggState struct {
	keys  map[string]string
	count float64
	sums  []float64
	mins  []float64
	maxs  []float64
	n     []float64
	dc    []map[string]struct{}
}

func (m *Memory) Aggregate(_ context.Context, r AggRequest) ([]AggRow, error) {
	aggs := defaultAggs(r.Aggs)
	groups := map[string]*aggState{}
	m.scan(r.Scope, r.Filter, func(e *schema.Event) {
		vals := make([]string, len(r.By))
		for i, f := range r.By {
			v, _ := e.Get(f)
			vals[i] = v
		}
		k := strings.Join(vals, "\x00")
		g := groups[k]
		if g == nil {
			g = &aggState{keys: map[string]string{}, sums: make([]float64, len(aggs)), mins: make([]float64, len(aggs)),
				maxs: make([]float64, len(aggs)), n: make([]float64, len(aggs)), dc: make([]map[string]struct{}, len(aggs))}
			for i, f := range r.By {
				g.keys[f] = vals[i]
			}
			for i := range aggs {
				g.mins[i] = math.Inf(1)
				g.maxs[i] = math.Inf(-1)
			}
			groups[k] = g
		}
		g.count++
		for i, a := range aggs {
			switch a.Func {
			case "count":
			case "dc":
				v, ok := e.Get(a.Field)
				if ok && v != "" {
					if g.dc[i] == nil {
						g.dc[i] = map[string]struct{}{}
					}
					g.dc[i][v] = struct{}{}
				}
			default:
				v, ok := e.GetNum(a.Field)
				if !ok {
					continue
				}
				g.sums[i] += v
				g.n[i]++
				g.mins[i] = math.Min(g.mins[i], v)
				g.maxs[i] = math.Max(g.maxs[i], v)
			}
		}
	})
	rows := make([]AggRow, 0, len(groups))
	for _, g := range groups {
		row := AggRow{Keys: g.keys, Values: map[string]float64{}}
		for i, a := range aggs {
			var v float64
			switch a.Func {
			case "count":
				v = g.count
			case "sum":
				v = g.sums[i]
			case "avg":
				if g.n[i] > 0 {
					v = g.sums[i] / g.n[i]
				}
			case "min":
				if g.n[i] > 0 {
					v = g.mins[i]
				}
			case "max":
				if g.n[i] > 0 {
					v = g.maxs[i]
				}
			case "dc":
				v = float64(len(g.dc[i]))
			}
			row.Values[a.Alias] = v
		}
		rows = append(rows, row)
	}
	sortRows(rows, r.Sort, aggs)
	limit := clampLimit(r.Limit, 1000, MaxAggLimit)
	if len(rows) > limit {
		rows = rows[:limit]
	}
	return rows, nil
}

func (m *Memory) Histogram(ctx context.Context, r HistRequest) (*HistResult, error) {
	if r.Span <= 0 {
		r.Span = AutoSpan(r.From, r.To)
	}
	if r.Agg.Func == "" {
		r.Agg = query.Agg{Func: "count", Alias: "count"}
	}
	buckets := buildBuckets(r.From, r.To, r.Span)
	idx := make(map[int64]int, len(buckets))
	for i, b := range buckets {
		idx[b.Unix()] = i
	}
	var top map[string]bool
	if r.By != "" {
		n := clampLimit(r.TopN, 5, 50)
		rows, err := m.Aggregate(ctx, AggRequest{Scope: r.Scope, Filter: r.Filter, By: []string{r.By}, Aggs: []query.Agg{r.Agg}, Limit: n})
		if err != nil {
			return nil, err
		}
		top = map[string]bool{}
		for _, row := range rows {
			top[row.Keys[r.By]] = true
		}
	}
	series := map[string][]float64{}
	order := []string{}
	m.scan(r.Scope, r.Filter, func(e *schema.Event) {
		i, ok := idx[bucketStart(e.Timestamp, r.Span).Unix()]
		if !ok {
			return
		}
		name := r.Agg.Alias
		if r.By != "" {
			v, _ := e.Get(r.By)
			if !top[v] {
				v = "other"
			}
			name = v
		}
		s, ok := series[name]
		if !ok {
			s = make([]float64, len(buckets))
			series[name] = s
			order = append(order, name)
		}
		switch r.Agg.Func {
		case "count":
			s[i]++
		default:
			if v, ok := e.GetNum(r.Agg.Field); ok {
				if r.Agg.Func == "max" {
					s[i] = math.Max(s[i], v)
				} else {
					s[i] += v
				}
			}
		}
	})
	res := &HistResult{Buckets: buckets, Span: int64(r.Span / time.Second)}
	for _, name := range order {
		s := Series{Name: name, Values: series[name]}
		for _, v := range s.Values {
			s.Total += v
		}
		res.Series = append(res.Series, s)
	}
	sortSeries(res.Series)
	return res, nil
}

func sortSeries(s []Series) {
	sort.SliceStable(s, func(i, j int) bool {
		if s[i].Name == "other" {
			return false
		}
		if s[j].Name == "other" {
			return true
		}
		return s[i].Total > s[j].Total
	})
}

func (m *Memory) Get(_ context.Context, s Scope, id string) (*schema.Event, error) {
	var found *schema.Event
	s.From, s.To = time.Time{}, time.Time{}
	m.scan(s, nil, func(e *schema.Event) {
		if found == nil && e.ID == id {
			c := *e
			found = &c
		}
	})
	if found == nil {
		return nil, ErrNotFound
	}
	return found, nil
}

func (m *Memory) Usage(_ context.Context, s Scope) ([]UsageRow, error) {
	type k struct {
		t, st string
		d     int64
	}
	acc := map[k]*UsageRow{}
	m.scan(s, nil, func(e *schema.Event) {
		day := e.Timestamp.UTC().Truncate(24 * time.Hour)
		key := k{e.TenantID, e.SourceType, day.Unix()}
		r := acc[key]
		if r == nil {
			r = &UsageRow{TenantID: e.TenantID, Day: day, SourceType: e.SourceType}
			acc[key] = r
		}
		r.Events++
		r.Bytes += uint64(len(e.Raw) + len(e.Message))
	})
	out := make([]UsageRow, 0, len(acc))
	for _, r := range acc {
		out = append(out, *r)
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].Day.Equal(out[j].Day) {
			return out[i].Day.Before(out[j].Day)
		}
		if out[i].TenantID != out[j].TenantID {
			return out[i].TenantID < out[j].TenantID
		}
		return out[i].SourceType < out[j].SourceType
	})
	return out, nil
}

func (m *Memory) SetRetention(_ context.Context, tenantID string, days int) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, e := range m.byTenant[tenantID] {
		e.RetentionDays = uint16(days)
	}
	return nil
}

func (m *Memory) DeleteTenant(_ context.Context, tenantID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.total -= len(m.byTenant[tenantID])
	delete(m.byTenant, tenantID)
	return nil
}

func (m *Memory) Ping(context.Context) error { return nil }
func (m *Memory) Close() error               { return nil }
