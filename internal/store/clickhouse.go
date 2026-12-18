package store

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/bhd-cap/logged/internal/query"
	"github.com/bhd-cap/logged/internal/schema"
)

// ClickHouseConfig configures the ClickHouse store (HTTP interface).
type ClickHouseConfig struct {
	URL           string // http://clickhouse:8123
	Database      string
	User          string
	Password      string
	StoragePolicy string // optional, e.g. "tiered" (hot SSD + S3 cold)
	HotDays       int    // with StoragePolicy: move parts to volume "cold" after N days
	QueryTimeout  time.Duration
}

// ClickHouse is the production EventStore.
type ClickHouse struct {
	cfg  ClickHouseConfig
	http *http.Client
}

// NewClickHouse connects and (optionally) creates the schema.
func NewClickHouse(ctx context.Context, cfg ClickHouseConfig, migrate bool) (*ClickHouse, error) {
	if cfg.Database == "" {
		cfg.Database = "logged"
	}
	if cfg.QueryTimeout == 0 {
		cfg.QueryTimeout = 60 * time.Second
	}
	c := &ClickHouse{cfg: cfg, http: &http.Client{Timeout: cfg.QueryTimeout + 10*time.Second}}
	if err := c.Ping(ctx); err != nil {
		return nil, err
	}
	if migrate {
		if err := c.Migrate(ctx); err != nil {
			return nil, err
		}
	}
	return c, nil
}

// DDL returns the schema statements (exported for docs / manual apply).
func (c *ClickHouse) DDL() []string {
	db := c.cfg.Database
	ttl := "toDateTime(ts) + toIntervalDay(retention_days)"
	settings := "index_granularity = 8192"
	if c.cfg.StoragePolicy != "" {
		settings += ", storage_policy = '" + strings.ReplaceAll(c.cfg.StoragePolicy, "'", "") + "'"
		if c.cfg.HotDays > 0 {
			ttl = fmt.Sprintf("toDateTime(ts) + INTERVAL %d DAY TO VOLUME 'cold', %s", c.cfg.HotDays, ttl)
		}
	}
	return []string{
		"CREATE DATABASE IF NOT EXISTS `" + db + "`",
		`CREATE TABLE IF NOT EXISTS ` + "`" + db + "`" + `.events (
	tenant_id LowCardinality(String),
	ts DateTime64(3, 'UTC'),
	ingest_ts DateTime64(3, 'UTC') DEFAULT now64(3),
	id UUID,
	collector_id LowCardinality(String),
	source_type LowCardinality(String),
	source_ip String,
	vendor LowCardinality(String),
	product LowCardinality(String),
	category LowCardinality(String),
	action LowCardinality(String),
	outcome LowCardinality(String),
	severity UInt8,
	message String CODEC(ZSTD(3)),
	src_ip String,
	src_port UInt16,
	dst_ip String,
	dst_port UInt16,
	protocol LowCardinality(String),
	app LowCardinality(String),
	direction LowCardinality(String),
	bytes_in UInt64,
	bytes_out UInt64,
	packets UInt64,
	duration_ms UInt64,
	host String,
	src_host String,
	dst_host String,
	user String,
	user_domain LowCardinality(String),
	target_user String,
	process String,
	command_line String CODEC(ZSTD(3)),
	file_hash String,
	file_path String,
	url String CODEC(ZSTD(3)),
	domain String,
	src_country LowCardinality(String),
	dst_country LowCardinality(String),
	rule_name String,
	signature String,
	signature_id String,
	tags Array(LowCardinality(String)),
	attrs Map(LowCardinality(String), String) CODEC(ZSTD(3)),
	raw String CODEC(ZSTD(6)),
	retention_days UInt16 DEFAULT 395,
	INDEX idx_src_ip src_ip TYPE bloom_filter(0.01) GRANULARITY 4,
	INDEX idx_dst_ip dst_ip TYPE bloom_filter(0.01) GRANULARITY 4,
	INDEX idx_user lower(user) TYPE bloom_filter(0.01) GRANULARITY 4,
	INDEX idx_host lower(host) TYPE bloom_filter(0.01) GRANULARITY 4,
	INDEX idx_domain domain TYPE bloom_filter(0.01) GRANULARITY 4,
	INDEX idx_hash file_hash TYPE bloom_filter(0.01) GRANULARITY 4,
	INDEX idx_id id TYPE bloom_filter(0.001) GRANULARITY 4,
	INDEX idx_msg lower(message) TYPE tokenbf_v1(32768, 3, 0) GRANULARITY 4
) ENGINE = MergeTree
PARTITION BY toYYYYMM(ts)
ORDER BY (tenant_id, toStartOfHour(ts), source_type, ts)
TTL ` + ttl + `
SETTINGS ` + settings,
		// Daily rollup for usage/billing and fast fleet dashboards.
		`CREATE TABLE IF NOT EXISTS ` + "`" + db + "`" + `.usage_daily (
	tenant_id LowCardinality(String),
	day Date,
	source_type LowCardinality(String),
	events UInt64,
	bytes UInt64
) ENGINE = SummingMergeTree
PARTITION BY toYYYYMM(day)
ORDER BY (tenant_id, day, source_type)
TTL day + INTERVAL 1095 DAY`,
		`CREATE MATERIALIZED VIEW IF NOT EXISTS ` + "`" + db + "`" + `.usage_daily_mv TO ` + "`" + db + "`" + `.usage_daily AS
SELECT tenant_id, toDate(ts) AS day, source_type, count() AS events, sum(length(raw) + length(message)) AS bytes
FROM ` + "`" + db + "`" + `.events GROUP BY tenant_id, day, source_type`,
	}
}

// Migrate applies DDL idempotently.
func (c *ClickHouse) Migrate(ctx context.Context) error {
	for _, stmt := range c.DDL() {
		if err := c.exec(ctx, stmt, nil); err != nil {
			return fmt.Errorf("clickhouse migrate: %w", err)
		}
	}
	return nil
}

func (c *ClickHouse) request(ctx context.Context, sql string, params map[string]string, body io.Reader, gz bool, settings map[string]string) (*http.Response, error) {
	u, err := url.Parse(c.cfg.URL)
	if err != nil {
		return nil, err
	}
	q := u.Query()
	if !strings.HasPrefix(sql, "CREATE DATABASE") && !strings.HasPrefix(sql, "DROP DATABASE") {
		q.Set("database", c.cfg.Database)
	}
	for k, v := range params {
		q.Set("param_"+k, v)
	}
	for k, v := range settings {
		q.Set(k, v)
	}
	var reqBody io.Reader
	if body != nil {
		q.Set("query", sql)
		reqBody = body
	} else {
		reqBody = strings.NewReader(sql)
	}
	u.RawQuery = q.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u.String(), reqBody)
	if err != nil {
		return nil, err
	}
	if c.cfg.User != "" {
		req.Header.Set("X-ClickHouse-User", c.cfg.User)
		req.Header.Set("X-ClickHouse-Key", c.cfg.Password)
	}
	if gz {
		req.Header.Set("Content-Encoding", "gzip")
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		resp.Body.Close()
		return nil, fmt.Errorf("clickhouse: %s: %s", resp.Status, strings.TrimSpace(string(b)))
	}
	return resp, nil
}

func (c *ClickHouse) exec(ctx context.Context, sql string, params map[string]string) error {
	resp, err := c.request(ctx, sql, params, nil, false, nil)
	if err != nil {
		return err
	}
	io.Copy(io.Discard, resp.Body)
	return resp.Body.Close()
}

func (c *ClickHouse) selectSettings() map[string]string {
	return map[string]string{
		"readonly":           "2",
		"max_execution_time": strconv.Itoa(int(c.cfg.QueryTimeout / time.Second)),
		"output_format_json_quote_64bit_integers": "0",
		"date_time_output_format":                 "iso",
		"max_result_rows":                         "100000",
		"result_overflow_mode":                    "break",
	}
}

// selectRows runs a query with FORMAT JSONEachRow and calls fn for each row.
func (c *ClickHouse) selectRows(ctx context.Context, sql string, params map[string]string, fn func(line []byte) error) error {
	resp, err := c.request(ctx, sql+" FORMAT JSONEachRow", params, nil, false, c.selectSettings())
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	sc := bufio.NewScanner(resp.Body)
	sc.Buffer(make([]byte, 0, 1<<20), 64<<20)
	for sc.Scan() {
		line := sc.Bytes()
		if len(line) == 0 {
			continue
		}
		// ClickHouse reports mid-stream errors as a trailing text line.
		if bytes.HasPrefix(line, []byte("Code:")) {
			return errors.New("clickhouse: " + string(line))
		}
		if err := fn(line); err != nil {
			return err
		}
	}
	return sc.Err()
}

// Insert writes a batch with JSONEachRow over gzip.
func (c *ClickHouse) Insert(ctx context.Context, events []schema.Event) error {
	if len(events) == 0 {
		return nil
	}
	var buf bytes.Buffer
	zw, _ := gzip.NewWriterLevel(&buf, gzip.BestSpeed)
	enc := json.NewEncoder(zw)
	for i := range events {
		if err := enc.Encode(&events[i]); err != nil {
			return err
		}
	}
	if err := zw.Close(); err != nil {
		return err
	}
	settings := map[string]string{
		"date_time_input_format":           "best_effort",
		"input_format_skip_unknown_fields": "1",
		"async_insert":                     "1",
		"wait_for_async_insert":            "1",
	}
	resp, err := c.request(ctx, "INSERT INTO events FORMAT JSONEachRow", nil, &buf, true, settings)
	if err != nil {
		return err
	}
	io.Copy(io.Discard, resp.Body)
	return resp.Body.Close()
}

// scopeWhere renders tenant + time constraints.
func (c *ClickHouse) scopeWhere(b *query.SQL, s Scope) (string, error) {
	var parts []string
	if !s.AllTenants {
		if len(s.Tenants) == 0 {
			return "", errors.New("store: empty tenant scope")
		}
		parts = append(parts, "tenant_id IN "+b.Param("Array(String)", chArray(s.Tenants)))
	}
	if !s.From.IsZero() {
		parts = append(parts, "ts >= "+b.Param("DateTime64(3, 'UTC')", fmtTS(s.From)))
	}
	if !s.To.IsZero() {
		parts = append(parts, "ts < "+b.Param("DateTime64(3, 'UTC')", fmtTS(s.To)))
	}
	if len(parts) == 0 {
		return "1", nil
	}
	return strings.Join(parts, " AND "), nil
}

func fmtTS(t time.Time) string { return t.UTC().Format("2006-01-02 15:04:05.000") }

func (c *ClickHouse) where(b *query.SQL, s Scope, f *query.Node) (string, error) {
	sw, err := c.scopeWhere(b, s)
	if err != nil {
		return "", err
	}
	if f == nil || f.Op == query.OpTrue {
		return sw, nil
	}
	return sw + " AND (" + b.Where(f) + ")", nil
}

func (c *ClickHouse) Search(ctx context.Context, r SearchRequest) (*SearchResult, error) {
	start := time.Now()
	b := query.NewSQL()
	w, err := c.where(b, r.Scope, r.Filter)
	if err != nil {
		return nil, err
	}
	limit := clampLimit(r.Limit, DefaultLimit, MaxLimit)
	order := "ts DESC"
	if len(r.Sort) > 0 {
		var parts []string
		for _, k := range r.Sort {
			dir := " ASC"
			if k.Desc {
				dir = " DESC"
			}
			parts = append(parts, b.FieldExpr(k.Field)+dir)
		}
		order = strings.Join(parts, ", ")
	}
	sql := "SELECT * FROM events WHERE " + w + " ORDER BY " + order + " LIMIT " + strconv.Itoa(limit) + " OFFSET " + strconv.Itoa(max(0, r.Offset))
	res := &SearchResult{}
	err = c.selectRows(ctx, sql, b.Params, func(line []byte) error {
		var e schema.Event
		if err := json.Unmarshal(line, &e); err != nil {
			return err
		}
		res.Events = append(res.Events, e)
		return nil
	})
	if err != nil {
		return nil, err
	}
	// Total: cheap when the page is not full.
	if len(res.Events) < limit && r.Offset == 0 {
		res.Total = uint64(len(res.Events))
	} else {
		err = c.selectRows(ctx, "SELECT count() AS n FROM events WHERE "+w, b.Params, func(line []byte) error {
			var row struct {
				N uint64 `json:"n"`
			}
			if err := json.Unmarshal(line, &row); err != nil {
				return err
			}
			res.Total = row.N
			return nil
		})
		if err != nil {
			return nil, err
		}
	}
	res.TookMs = time.Since(start).Milliseconds()
	return res, nil
}

func (c *ClickHouse) Aggregate(ctx context.Context, r AggRequest) ([]AggRow, error) {
	aggs := defaultAggs(r.Aggs)
	b := query.NewSQL()
	w, err := c.where(b, r.Scope, r.Filter)
	if err != nil {
		return nil, err
	}
	var sel, group []string
	for i, f := range r.By {
		alias := "k" + strconv.Itoa(i)
		sel = append(sel, "toString("+b.FieldExpr(f)+") AS "+alias)
		group = append(group, alias)
	}
	for i, a := range aggs {
		sel = append(sel, "toFloat64("+b.AggExpr(a)+") AS v"+strconv.Itoa(i))
	}
	sql := "SELECT " + strings.Join(sel, ", ") + " FROM events WHERE " + w
	if len(group) > 0 {
		sql += " GROUP BY " + strings.Join(group, ", ")
	}
	// Sorting: translate aliases/fields to SQL positions.
	keys := r.Sort
	if len(keys) == 0 {
		keys = []query.SortKey{{Field: aggs[0].Alias, Desc: true}}
	}
	var order []string
	for _, k := range keys {
		expr := ""
		for i, a := range aggs {
			if a.Alias == k.Field {
				expr = "v" + strconv.Itoa(i)
			}
		}
		for i, f := range r.By {
			if f == k.Field {
				expr = "k" + strconv.Itoa(i)
			}
		}
		if expr == "" {
			continue
		}
		if k.Desc {
			expr += " DESC"
		}
		order = append(order, expr)
	}
	if len(order) > 0 && len(group) > 0 {
		sql += " ORDER BY " + strings.Join(order, ", ")
	}
	sql += " LIMIT " + strconv.Itoa(clampLimit(r.Limit, 1000, MaxAggLimit))
	var rows []AggRow
	err = c.selectRows(ctx, sql, b.Params, func(line []byte) error {
		var m map[string]any
		if err := json.Unmarshal(line, &m); err != nil {
			return err
		}
		row := AggRow{Keys: map[string]string{}, Values: map[string]float64{}}
		for i, f := range r.By {
			row.Keys[f], _ = m["k"+strconv.Itoa(i)].(string)
		}
		for i, a := range aggs {
			row.Values[a.Alias] = toF(m["v"+strconv.Itoa(i)])
		}
		rows = append(rows, row)
		return nil
	})
	return rows, err
}

func toF(v any) float64 {
	switch t := v.(type) {
	case float64:
		return t
	case string:
		f, _ := strconv.ParseFloat(t, 64)
		return f
	}
	return 0
}

func (c *ClickHouse) Histogram(ctx context.Context, r HistRequest) (*HistResult, error) {
	if r.Span <= 0 {
		r.Span = AutoSpan(r.From, r.To)
	}
	if r.Agg.Func == "" {
		r.Agg = query.Agg{Func: "count", Alias: "count"}
	}
	buckets := buildBuckets(r.From, r.To, r.Span)
	idx := make(map[int64]int, len(buckets))
	for i, bk := range buckets {
		idx[bk.Unix()] = i
	}
	var top []string
	if r.By != "" {
		rows, err := c.Aggregate(ctx, AggRequest{Scope: r.Scope, Filter: r.Filter, By: []string{r.By}, Aggs: []query.Agg{r.Agg}, Limit: clampLimit(r.TopN, 5, 50)})
		if err != nil {
			return nil, err
		}
		for _, row := range rows {
			top = append(top, row.Keys[r.By])
		}
	}
	b := query.NewSQL()
	w, err := c.where(b, r.Scope, r.Filter)
	if err != nil {
		return nil, err
	}
	spanSec := int64(r.Span / time.Second)
	sel := "toUnixTimestamp(toStartOfInterval(ts, INTERVAL " + strconv.FormatInt(spanSec, 10) + " SECOND)) AS b"
	group := "b"
	if r.By != "" {
		p := b.Param("Array(String)", chArray(top))
		fe := "toString(" + b.FieldExpr(r.By) + ")"
		sel += ", if(has(" + p + ", " + fe + "), " + fe + ", 'other') AS k"
		group += ", k"
	}
	sel += ", toFloat64(" + b.AggExpr(r.Agg) + ") AS v"
	sql := "SELECT " + sel + " FROM events WHERE " + w + " GROUP BY " + group
	series := map[string][]float64{}
	var order []string
	err = c.selectRows(ctx, sql, b.Params, func(line []byte) error {
		var row struct {
			B json.Number `json:"b"`
			K string      `json:"k"`
			V float64     `json:"v"`
		}
		if err := json.Unmarshal(line, &row); err != nil {
			return err
		}
		ts, _ := row.B.Int64()
		i, ok := idx[ts]
		if !ok {
			return nil
		}
		name := r.Agg.Alias
		if r.By != "" {
			name = row.K
		}
		s, ok := series[name]
		if !ok {
			s = make([]float64, len(buckets))
			series[name] = s
			order = append(order, name)
		}
		s[i] += row.V
		return nil
	})
	if err != nil {
		return nil, err
	}
	res := &HistResult{Buckets: buckets, Span: spanSec}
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

func (c *ClickHouse) Get(ctx context.Context, s Scope, id string) (*schema.Event, error) {
	b := query.NewSQL()
	w, err := c.scopeWhere(b, s)
	if err != nil {
		return nil, err
	}
	sql := "SELECT * FROM events WHERE " + w + " AND id = " + b.Param("UUID", id) + " LIMIT 1"
	var out *schema.Event
	err = c.selectRows(ctx, sql, b.Params, func(line []byte) error {
		var e schema.Event
		if err := json.Unmarshal(line, &e); err != nil {
			return err
		}
		out = &e
		return nil
	})
	if err != nil {
		if strings.Contains(err.Error(), "UUID") {
			return nil, ErrNotFound
		}
		return nil, err
	}
	if out == nil {
		return nil, ErrNotFound
	}
	return out, nil
}

func (c *ClickHouse) Usage(ctx context.Context, s Scope) ([]UsageRow, error) {
	b := query.NewSQL()
	var parts []string
	if !s.AllTenants {
		if len(s.Tenants) == 0 {
			return nil, errors.New("store: empty tenant scope")
		}
		parts = append(parts, "tenant_id IN "+b.Param("Array(String)", chArray(s.Tenants)))
	}
	if !s.From.IsZero() {
		parts = append(parts, "day >= toDate("+b.Param("DateTime", s.From.UTC().Format("2006-01-02 15:04:05"))+")")
	}
	if !s.To.IsZero() {
		parts = append(parts, "day <= toDate("+b.Param("DateTime", s.To.UTC().Format("2006-01-02 15:04:05"))+")")
	}
	w := "1"
	if len(parts) > 0 {
		w = strings.Join(parts, " AND ")
	}
	sql := "SELECT tenant_id, toString(day) AS day, source_type, sum(events) AS events, sum(bytes) AS bytes FROM usage_daily WHERE " + w +
		" GROUP BY tenant_id, day, source_type ORDER BY day, tenant_id, source_type"
	var out []UsageRow
	err := c.selectRows(ctx, sql, b.Params, func(line []byte) error {
		var row struct {
			TenantID   string `json:"tenant_id"`
			Day        string `json:"day"`
			SourceType string `json:"source_type"`
			Events     uint64 `json:"events"`
			Bytes      uint64 `json:"bytes"`
		}
		if err := json.Unmarshal(line, &row); err != nil {
			return err
		}
		d, _ := time.Parse("2006-01-02", row.Day)
		out = append(out, UsageRow{TenantID: row.TenantID, Day: d, SourceType: row.SourceType, Events: row.Events, Bytes: row.Bytes})
		return nil
	})
	sort.SliceStable(out, func(i, j int) bool { return out[i].Day.Before(out[j].Day) })
	return out, err
}

// SetRetention re-stamps existing rows (an async mutation; TTL applies at the next merge).
func (c *ClickHouse) SetRetention(ctx context.Context, tenantID string, days int) error {
	if days < 1 || days > 3650 {
		return errors.New("store: retention must be 1..3650 days")
	}
	b := query.NewSQL()
	sql := "ALTER TABLE events UPDATE retention_days = " + b.Param("UInt16", strconv.Itoa(days)) +
		" WHERE tenant_id = " + b.Param("String", tenantID) + " AND retention_days != " + b.Param("UInt16", strconv.Itoa(days))
	return c.exec(ctx, sql, b.Params)
}

func (c *ClickHouse) DeleteTenant(ctx context.Context, tenantID string) error {
	b := query.NewSQL()
	p := b.Param("String", tenantID)
	if err := c.exec(ctx, "ALTER TABLE events DELETE WHERE tenant_id = "+p, b.Params); err != nil {
		return err
	}
	return c.exec(ctx, "ALTER TABLE usage_daily DELETE WHERE tenant_id = "+p, b.Params)
}

// ArchiveDay exports one tenant-day to S3-compatible storage as gzipped JSON
// lines (compliance archive; pair with bucket Object Lock for immutability).
func (c *ClickHouse) ArchiveDay(ctx context.Context, tenantID string, day time.Time, s3URL, accessKey, secretKey string) error {
	b := query.NewSQL()
	dest := strings.TrimRight(s3URL, "/") + "/" + url.PathEscape(tenantID) + "/" + day.Format("2006/01/02") + "/events.jsonl.gz"
	sql := "INSERT INTO FUNCTION s3(" + b.Param("String", dest) + ", " + b.Param("String", accessKey) + ", " + b.Param("String", secretKey) +
		", 'JSONEachRow', 'auto', 'gzip') SELECT * FROM events WHERE tenant_id = " + b.Param("String", tenantID) +
		" AND toDate(ts) = toDate(" + b.Param("DateTime", day.UTC().Format("2006-01-02 15:04:05")) + ")" +
		" SETTINGS s3_truncate_on_insert = 1"
	return c.exec(ctx, sql, b.Params)
}

func (c *ClickHouse) Ping(ctx context.Context) error {
	u := strings.TrimRight(c.cfg.URL, "/") + "/ping"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return err
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return fmt.Errorf("clickhouse ping: %w", err)
	}
	resp.Body.Close()
	if resp.StatusCode != 200 {
		return fmt.Errorf("clickhouse ping: %s", resp.Status)
	}
	return nil
}

func (c *ClickHouse) Close() error { c.http.CloseIdleConnections(); return nil }

// chArray renders a ClickHouse Array(String) literal for a query parameter value.
func chArray(vals []string) string {
	var sb strings.Builder
	sb.WriteByte('[')
	for i, v := range vals {
		if i > 0 {
			sb.WriteByte(',')
		}
		sb.WriteByte('\'')
		for _, r := range v {
			switch r {
			case '\\', '\'':
				sb.WriteByte('\\')
			}
			sb.WriteRune(r)
		}
		sb.WriteByte('\'')
	}
	sb.WriteByte(']')
	return sb.String()
}
