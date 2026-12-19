// Package store persists and queries normalized events.
//
// Two implementations share one interface and one conformance test suite:
//   - ClickHouse (production): columnar, compressed, per-row TTL retention.
//   - Memory (demo/tests): bounded in-process store.
package store

import (
	"context"
	"errors"
	"sort"
	"strconv"
	"time"

	"github.com/bhd-cap/logged/internal/query"
	"github.com/bhd-cap/logged/internal/schema"
)

// ErrNotFound is returned when an event does not exist in scope.
var ErrNotFound = errors.New("not found")

// Scope restricts every read to a tenant set and time range.
// An empty Tenants slice matches nothing unless AllTenants is set; the API
// layer decides whether the caller may use AllTenants.
type Scope struct {
	Tenants    []string
	AllTenants bool
	From, To   time.Time
}

// SearchRequest returns matching events, newest first by default.
type SearchRequest struct {
	Scope
	Filter *query.Node
	Limit  int
	Offset int
	Sort   []query.SortKey
}

// SearchResult holds events and the total match count.
type SearchResult struct {
	Events []schema.Event `json:"events"`
	Total  uint64         `json:"total"`
	TookMs int64          `json:"took_ms"`
}

// AggRequest groups and aggregates.
type AggRequest struct {
	Scope
	Filter *query.Node
	By     []string
	Aggs   []query.Agg
	Sort   []query.SortKey
	Limit  int
}

// AggRow is one result group: by-field values and aggregate values.
type AggRow struct {
	Keys   map[string]string  `json:"keys"`
	Values map[string]float64 `json:"values"`
}

// HistRequest buckets events over time, optionally split by a field (top N + "other").
type HistRequest struct {
	Scope
	Filter *query.Node
	Span   time.Duration
	By     string
	Agg    query.Agg
	TopN   int
}

// Series is one line in a histogram.
type Series struct {
	Name   string    `json:"name"`
	Values []float64 `json:"values"`
	Total  float64   `json:"total"`
}

// HistResult is a dense time series (missing buckets are zero).
type HistResult struct {
	Buckets []time.Time `json:"buckets"`
	Span    int64       `json:"span_seconds"`
	Series  []Series    `json:"series"`
}

// UsageRow is per-tenant, per-day ingest volume (billing / licensing).
type UsageRow struct {
	TenantID   string    `json:"tenant_id"`
	Day        time.Time `json:"day"`
	SourceType string    `json:"source_type"`
	Events     uint64    `json:"events"`
	Bytes      uint64    `json:"bytes"`
}

// EventStore is the storage contract.
type EventStore interface {
	Insert(ctx context.Context, events []schema.Event) error
	Search(ctx context.Context, r SearchRequest) (*SearchResult, error)
	Aggregate(ctx context.Context, r AggRequest) ([]AggRow, error)
	Histogram(ctx context.Context, r HistRequest) (*HistResult, error)
	Get(ctx context.Context, s Scope, id string) (*schema.Event, error)
	Usage(ctx context.Context, s Scope) ([]UsageRow, error)
	// SetRetention re-stamps stored rows for a tenant (new rows take the value at ingest).
	SetRetention(ctx context.Context, tenantID string, days int) error
	DeleteTenant(ctx context.Context, tenantID string) error
	Ping(ctx context.Context) error
	Close() error
}

// Defaults and limits.
const (
	DefaultLimit = 100
	MaxLimit     = 10000
	MaxAggLimit  = 10000
	MaxBuckets   = 2000
)

func clampLimit(n, def, max int) int {
	if n <= 0 {
		return def
	}
	if n > max {
		return max
	}
	return n
}

// AutoSpan picks a readable bucket size for a range (≈ 60-120 buckets).
func AutoSpan(from, to time.Time) time.Duration {
	d := to.Sub(from)
	for _, s := range []time.Duration{time.Minute, 5 * time.Minute, 10 * time.Minute, 15 * time.Minute, 30 * time.Minute,
		time.Hour, 3 * time.Hour, 6 * time.Hour, 12 * time.Hour, 24 * time.Hour, 7 * 24 * time.Hour} {
		if d/s <= 120 {
			return s
		}
	}
	return 30 * 24 * time.Hour
}

// bucketStart aligns t to span (UTC epoch alignment, like ClickHouse toStartOfInterval).
func bucketStart(t time.Time, span time.Duration) time.Time {
	sec := int64(span / time.Second)
	if sec <= 0 {
		sec = 60
	}
	u := t.Unix()
	return time.Unix(u-((u%sec)+sec)%sec, 0).UTC()
}

func buildBuckets(from, to time.Time, span time.Duration) []time.Time {
	var out []time.Time
	for b := bucketStart(from, span); !b.After(to) && len(out) < MaxBuckets; b = b.Add(span) {
		out = append(out, b)
	}
	return out
}

// sortRows orders aggregation rows by sort keys (aggregate alias or by-field).
func sortRows(rows []AggRow, keys []query.SortKey, aggs []query.Agg) {
	if len(keys) == 0 && len(aggs) > 0 {
		keys = []query.SortKey{{Field: aggs[0].Alias, Desc: true}}
	}
	sort.SliceStable(rows, func(i, j int) bool {
		for _, k := range keys {
			vi, iok := rows[i].Values[k.Field]
			vj, jok := rows[j].Values[k.Field]
			if iok || jok {
				if vi == vj {
					continue
				}
				if k.Desc {
					return vi > vj
				}
				return vi < vj
			}
			si, sj := rows[i].Keys[k.Field], rows[j].Keys[k.Field]
			if si == sj {
				continue
			}
			if fi, err1 := strconv.ParseFloat(si, 64); err1 == nil {
				if fj, err2 := strconv.ParseFloat(sj, 64); err2 == nil {
					if k.Desc {
						return fi > fj
					}
					return fi < fj
				}
			}
			if k.Desc {
				return si > sj
			}
			return si < sj
		}
		return false
	})
}

// Flatten converts an AggRow into one JSON-friendly map.
func (r AggRow) Flatten() map[string]any {
	m := make(map[string]any, len(r.Keys)+len(r.Values))
	for k, v := range r.Keys {
		m[k] = v
	}
	for k, v := range r.Values {
		m[k] = v
	}
	return m
}

func defaultAggs(a []query.Agg) []query.Agg {
	if len(a) == 0 {
		return []query.Agg{{Func: "count", Alias: "count"}}
	}
	return a
}
