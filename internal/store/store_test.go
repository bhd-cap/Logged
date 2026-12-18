package store

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/bhd-cap/logged/internal/query"
	"github.com/bhd-cap/logged/internal/schema"
)

var base = time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)

func fixture() []schema.Event {
	var out []schema.Event
	mk := func(tenant string, minute int, src, dst string, port uint16, action string, bytes uint64, user string) schema.Event {
		return schema.Event{ID: schema.NewID(), TenantID: tenant, Timestamp: base.Add(time.Duration(minute) * time.Minute),
			IngestTime: base, SourceType: "fortinet", Category: "network", Action: action, Severity: 1,
			SrcIP: src, DstIP: dst, DstPort: port, BytesOut: bytes, User: user, Message: "conn " + action,
			Tags: []string{"fw"}, Attrs: map[string]string{"policyid": "5"}, Raw: "raw " + src, RetentionDays: 395}
	}
	for i := 0; i < 30; i++ {
		out = append(out, mk("t1", i, "10.0.0.1", "203.0.113.5", 443, "allow", 1000, "alice"))
	}
	for i := 0; i < 20; i++ {
		out = append(out, mk("t1", i*2, "10.0.0.2", "198.51.100.7", uint16(20+i), "deny", 10, "O'Brien"))
	}
	for i := 0; i < 10; i++ {
		out = append(out, mk("t2", i, "10.9.9.9", "203.0.113.5", 22, "deny", 5, "bob"))
	}
	return out
}

func conformance(t *testing.T, s EventStore) {
	ctx := context.Background()
	if err := s.Insert(ctx, fixture()); err != nil {
		t.Fatal(err)
	}
	waitFor := func(fn func() bool) {
		for i := 0; i < 50 && !fn(); i++ {
			time.Sleep(100 * time.Millisecond)
		}
	}
	scope := Scope{Tenants: []string{"t1"}, From: base.Add(-time.Hour), To: base.Add(2 * time.Hour)}
	waitFor(func() bool {
		r, _ := s.Search(ctx, SearchRequest{Scope: scope, Limit: 1})
		return r != nil && r.Total == 50
	})

	// Search with filter + tenant isolation
	f, _ := query.ParseFilter(`action:deny src_ip:10.0.0.0/8`)
	res, err := s.Search(ctx, SearchRequest{Scope: scope, Filter: f, Limit: 5})
	if err != nil {
		t.Fatal(err)
	}
	if res.Total != 20 || len(res.Events) != 5 {
		t.Fatalf("total %d len %d", res.Total, len(res.Events))
	}
	for _, e := range res.Events {
		if e.TenantID != "t1" || e.Action != "deny" {
			t.Fatalf("leak/bad row %+v", e)
		}
	}
	if !res.Events[0].Timestamp.After(res.Events[4].Timestamp) {
		t.Fatalf("not newest first")
	}
	if res.Events[0].Attrs["policyid"] != "5" || len(res.Events[0].Tags) != 1 {
		t.Fatalf("attrs/tags lost: %+v", res.Events[0])
	}
	// Quoted names with apostrophes survive params
	f, _ = query.ParseFilter(`user:"o'brien"`)
	res, err = s.Search(ctx, SearchRequest{Scope: scope, Filter: f, Limit: 1})
	if err != nil || res.Total != 20 {
		t.Fatalf("apostrophe search: %v %v", err, res)
	}
	// Attr + free text + numeric
	f, _ = query.ParseFilter(`policyid:5 "conn allow" bytes_out>=1000`)
	res, err = s.Search(ctx, SearchRequest{Scope: scope, Filter: f, Limit: 100})
	if err != nil || res.Total != 30 {
		t.Fatalf("attr/text search: %v total=%v", err, res.Total)
	}
	// Empty scope rejected or empty
	if r, err := s.Search(ctx, SearchRequest{Scope: Scope{}}); err == nil && r.Total != 0 {
		t.Fatalf("empty scope returned rows")
	}

	// Aggregate
	rows, err := s.Aggregate(ctx, AggRequest{Scope: scope, By: []string{"src_ip"},
		Aggs: []query.Agg{{Func: "count", Alias: "count"}, {Func: "sum", Field: "bytes_out", Alias: "bytes"}, {Func: "dc", Field: "dst_port", Alias: "ports"}},
		Sort: []query.SortKey{{Field: "bytes", Desc: true}}})
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 2 || rows[0].Keys["src_ip"] != "10.0.0.1" || rows[0].Values["bytes"] != 30000 || rows[1].Values["ports"] != 20 {
		t.Fatalf("agg %+v", rows)
	}
	// Aggregate on attribute, across tenants
	rows, err = s.Aggregate(ctx, AggRequest{Scope: Scope{AllTenants: true, From: scope.From, To: scope.To}, By: []string{"tenant_id", "attrs.policyid"}})
	if err != nil || len(rows) != 2 || rows[0].Values["count"] != 50 || rows[0].Keys["attrs.policyid"] != "5" {
		t.Fatalf("agg all %+v %v", rows, err)
	}

	// Histogram split by action
	h, err := s.Histogram(ctx, HistRequest{Scope: Scope{Tenants: []string{"t1"}, From: base, To: base.Add(time.Hour)}, Span: 10 * time.Minute, By: "action"})
	if err != nil {
		t.Fatal(err)
	}
	if len(h.Buckets) != 7 || len(h.Series) != 2 {
		t.Fatalf("hist buckets=%d series=%d", len(h.Buckets), len(h.Series))
	}
	var tot float64
	for _, se := range h.Series {
		tot += se.Total
	}
	if tot != 50 || h.Series[0].Name != "allow" || h.Series[0].Values[0] != 10 {
		t.Fatalf("hist %+v", h.Series)
	}

	// Get by id scoped
	one := res.Events[0]
	got, err := s.Get(ctx, Scope{Tenants: []string{"t1"}}, one.ID)
	if err != nil || got.ID != one.ID {
		t.Fatalf("get %v %v", err, got)
	}
	if _, err := s.Get(ctx, Scope{Tenants: []string{"t2"}}, one.ID); err != ErrNotFound {
		t.Fatalf("cross-tenant get should be not found, got %v", err)
	}

	// Usage
	waitFor(func() bool {
		u, _ := s.Usage(ctx, Scope{AllTenants: true})
		var n uint64
		for _, r := range u {
			n += r.Events
		}
		return n == 60
	})
	u, err := s.Usage(ctx, Scope{Tenants: []string{"t2"}})
	if err != nil || len(u) != 1 || u[0].Events != 10 {
		t.Fatalf("usage %+v %v", u, err)
	}
	if err := s.SetRetention(ctx, "t1", 400); err != nil {
		t.Fatal(err)
	}
}

func TestMemoryConformance(t *testing.T) { conformance(t, NewMemory(1000)) }

func TestMemoryEviction(t *testing.T) {
	m := NewMemory(100)
	var evs []schema.Event
	for i := 0; i < 250; i++ {
		evs = append(evs, schema.Event{ID: schema.NewID(), TenantID: "t", Timestamp: base})
	}
	_ = m.Insert(context.Background(), evs)
	if m.Len() > 100 {
		t.Fatalf("len %d", m.Len())
	}
}

// Runs when LOGGED_TEST_CLICKHOUSE=http://127.0.0.1:8123 is set.
func TestClickHouseConformance(t *testing.T) {
	u := os.Getenv("LOGGED_TEST_CLICKHOUSE")
	if u == "" {
		t.Skip("LOGGED_TEST_CLICKHOUSE not set")
	}
	db := "logged_test_" + time.Now().Format("150405")
	ctx := context.Background()
	ch, err := NewClickHouse(ctx, ClickHouseConfig{URL: u, Database: db}, true)
	if err != nil {
		t.Fatal(err)
	}
	defer ch.exec(ctx, "DROP DATABASE IF EXISTS `"+db+"`", nil)
	conformance(t, ch)
}
