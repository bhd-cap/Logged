package query

import (
	"strings"
	"testing"
	"time"

	"github.com/bhd-cap/logged/internal/schema"
)

func ev() *schema.Event {
	return &schema.Event{
		Timestamp: time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC),
		SrcIP:     "10.1.2.3", DstIP: "203.0.113.9", DstPort: 3389, Action: "deny", User: "Administrator",
		Category: "network", Message: "Deny TCP connection from outside", BytesOut: 5000,
		Tags: []string{"Firewall", "edge"}, Attrs: map[string]string{"src_zone": "outside", "logon_type": "3"},
	}
}

func TestFilterMatching(t *testing.T) {
	cases := map[string]bool{
		`src_ip:10.0.0.0/8`:                     true,
		`src_ip:192.168.0.0/16`:                 false,
		`action:DENY dst_port:3389`:             true,
		`action:deny AND NOT dst_port:3389`:     false,
		`dst_port:(22 OR 3389)`:                 true,
		`dst_port:(22, 80)`:                     false,
		`user:admin*`:                           true,
		`user:*strat*`:                          true,
		`user:*tor`:                             true,
		`user:a?min*`:                           true,
		`bytes_out>=5000 bytes_out<5001`:        true,
		`bytes_out>5000`:                        false,
		`"tcp connection"`:                      true,
		`connection`:                            true,
		`-category:dns`:                         true,
		`src_zone:outside`:                      true,
		`attrs.logon_type:3`:                    true,
		`logon_type>2`:                          true,
		`missing_attr:*`:                        false,
		`user:*`:                                true,
		`domain:*`:                              false,
		`tags:firewall`:                         true,
		`tags:fire*`:                            true,
		`user=~"^Adm[a-z]+$"`:                   true,
		`category:network OR category:dns`:      true,
		`(category:dns OR action:allow) user:*`: false,
		`action!=allow`:                         true,
		`ts>=2026-12-18T09:00:00Z`:              true,
		`ts<2026-12-18`:                         false,
		`*`:                                     true,
		``:                                      true,
		`src:10.1.2.3 dport:3389 username:administrator`: true,
	}
	e := ev()
	for q, want := range cases {
		n, err := ParseFilter(q)
		if err != nil {
			t.Fatalf("%q: %v", q, err)
		}
		if got := n.Match(e); got != want {
			t.Errorf("%q: got %v want %v (ast %s)", q, got, want, n)
		}
	}
}

func TestParseErrors(t *testing.T) {
	for _, q := range []string{`(a:b`, `x:"unterminated`, `| stats`, `a:b | bogus`, `bytes_out>abc`, `user=~"("`, `| stats sum()`} {
		if _, err := Parse(q); err == nil {
			t.Errorf("%q: expected error", q)
		}
	}
}

func TestPipelinePlans(t *testing.T) {
	q, err := Parse(`category:network | stats count(), sum(bytes_out) as total, dc(dst_port) by src_ip, dst_ip | sort -total | limit 5`)
	if err != nil {
		t.Fatal(err)
	}
	p := q.Plan()
	if p.Kind != PlanStats || len(p.Aggs) != 3 || p.Aggs[1].Alias != "total" || p.Aggs[2].Alias != "dc_dst_port" ||
		strings.Join(p.By, ",") != "src_ip,dst_ip" || p.Sort[0].Field != "total" || !p.Sort[0].Desc || p.Limit != 5 {
		t.Fatalf("%+v", p)
	}
	q, _ = Parse(`* | top 3 dst_port`)
	p = q.Plan()
	if p.Kind != PlanStats || p.Limit != 3 || p.By[0] != "dst_port" || !p.Sort[0].Desc {
		t.Fatalf("%+v", p)
	}
	q, err = Parse(`action:deny | timechart span=15m count() by source_type`)
	if err != nil {
		t.Fatal(err)
	}
	p = q.Plan()
	if p.Kind != PlanTimechart || p.Span != 15*time.Minute || p.By[0] != "source_type" {
		t.Fatalf("%+v", p)
	}
	q, _ = Parse(`| fields ts, src_ip, logon_type`)
	if p := q.Plan(); len(p.Fields) != 3 || p.Fields[2] != "attrs.logon_type" {
		t.Fatalf("%+v", p)
	}
}

func TestSQLParamsNoInjection(t *testing.T) {
	n, err := ParseFilter(`user:"x' OR 1=1 --" src_ip:10.0.0.0/8 logon_type:3 message:*drop* bytes_out>10`)
	if err != nil {
		t.Fatal(err)
	}
	b := NewSQL()
	sql := b.Where(n)
	if strings.Contains(sql, "OR 1=1") || strings.Contains(sql, "x'") {
		t.Fatalf("value leaked into SQL: %s", sql)
	}
	found := false
	for _, v := range b.Params {
		if v == "x' or 1=1 --" {
			found = true
		}
	}
	if !found {
		t.Fatalf("param missing: %v", b.Params)
	}
	if !strings.Contains(sql, "isIPAddressInRange(`src_ip`") || !strings.Contains(sql, "attrs[{") {
		t.Fatalf("sql: %s", sql)
	}
}

func TestParseTime(t *testing.T) {
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	for in, want := range map[string]time.Time{
		"now-1h": now.Add(-time.Hour), "-24h": now.Add(-24 * time.Hour), "7d": now.Add(-7 * 24 * time.Hour),
		"2026-12-01": time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC), "1766059200": time.Unix(1766059200, 0).UTC(),
	} {
		got, ok := ParseTime(in, now)
		if !ok || !got.Equal(want) {
			t.Errorf("%s: %v %v", in, got, ok)
		}
	}
}
