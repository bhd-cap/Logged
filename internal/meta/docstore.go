package meta

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"sort"
	"strings"
	"sync"
	"time"
)

// ErrNotFound is returned when a document is missing or out of scope.
var ErrNotFound = errors.New("not found")

// Scope limits which tenants' rows are visible. Global rows (tenant_id "")
// are visible when IncludeGlobal is set.
type Scope struct {
	All           bool
	Tenants       []string
	IncludeGlobal bool
}

// AllScope is the system/provider-wide scope.
var AllScope = Scope{All: true}

// TenantScope scopes to one tenant (plus global rows).
func TenantScope(id string) Scope { return Scope{Tenants: []string{id}, IncludeGlobal: true} }

// Allows reports whether a row with tenant id t is visible.
func (s Scope) Allows(t string) bool {
	if s.All {
		return true
	}
	if t == "" {
		return s.IncludeGlobal
	}
	for _, x := range s.Tenants {
		if x == t {
			return true
		}
	}
	return false
}

// rlsTenants is the list put into the Postgres RLS setting.
func (s Scope) rlsTenants() string {
	ts := append([]string(nil), s.Tenants...)
	if s.IncludeGlobal {
		ts = append(ts, "")
	}
	for i, t := range ts {
		ts[i] = strings.ReplaceAll(t, ",", "")
	}
	if len(ts) == 1 && ts[0] == "" {
		return "," // string_to_array(',', ',') = {"",""} → matches only global rows
	}
	return strings.Join(ts, ",")
}

// ColType is an indexed column type.
type ColType string

const (
	ColText ColType = "text"
	ColInt  ColType = "bigint"
	ColBool ColType = "boolean"
	ColTime ColType = "timestamptz"
)

// Col is an indexed column.
type Col struct {
	Name string
	Type ColType
}

// Kind describes one document table.
type Kind struct {
	Name string
	Cols []Col
	// index extracts the indexed column values from a document.
	index func(doc any) map[string]any
}

// ListQuery filters on indexed columns.
type ListQuery struct {
	Eq      map[string]any
	In      map[string][]any
	TimeCol string // column for From/To (must be ColTime)
	From    time.Time
	To      time.Time
	OrderBy string // indexed column, or "updated_at"
	Desc    bool
	Limit   int
	Offset  int
}

// DocStore is the storage backend.
type DocStore interface {
	Put(ctx context.Context, sc Scope, k *Kind, id, tenant string, doc any) error
	Get(ctx context.Context, sc Scope, k *Kind, id string, out any) error
	List(ctx context.Context, sc Scope, k *Kind, q ListQuery, out any) error
	Count(ctx context.Context, sc Scope, k *Kind, q ListQuery) (int, error)
	Delete(ctx context.Context, sc Scope, k *Kind, id string) error
	Close()
}

// ---------------------------------------------------------------------------
// Kind registry

func idx(fn func(doc any) map[string]any) func(any) map[string]any { return fn }

var (
	KTenants = &Kind{Name: "tenants", Cols: []Col{{"status", ColText}, {"name", ColText}}, index: idx(func(d any) map[string]any {
		t := d.(*Tenant)
		return map[string]any{"status": t.Status, "name": strings.ToLower(t.Name)}
	})}
	KUsers = &Kind{Name: "users", Cols: []Col{{"email", ColText}, {"entra_oid", ColText}, {"role", ColText}, {"invite_hash", ColText}, {"idp_key", ColText}}, index: idx(func(d any) map[string]any {
		u := d.(*User)
		return map[string]any{"email": strings.ToLower(u.Email), "entra_oid": u.EntraOID, "role": u.Role, "invite_hash": u.InviteHash, "idp_key": u.IdpKey}
	})}
	KAPIKeys = &Kind{Name: "api_keys", Cols: []Col{{"prefix", ColText}}, index: idx(func(d any) map[string]any {
		return map[string]any{"prefix": d.(*APIKey).Prefix}
	})}
	KCollectors = &Kind{Name: "collectors", Cols: []Col{{"token_prefix", ColText}, {"last_seen", ColTime}}, index: idx(func(d any) map[string]any {
		c := d.(*Collector)
		return map[string]any{"token_prefix": c.TokenPrefix, "last_seen": c.LastSeen}
	})}
	KConnectors = &Kind{Name: "connectors", Cols: []Col{{"type", ColText}, {"enabled", ColBool}}, index: idx(func(d any) map[string]any {
		c := d.(*Connector)
		return map[string]any{"type": c.Type, "enabled": c.Enabled}
	})}
	KRules = &Kind{Name: "rules", Cols: []Col{{"enabled", ColBool}, {"rule_type", ColText}, {"name", ColText}}, index: idx(func(d any) map[string]any {
		r := d.(*Rule)
		return map[string]any{"enabled": r.Enabled, "rule_type": r.Type, "name": strings.ToLower(r.Name)}
	})}
	KAlerts = &Kind{Name: "alerts", Cols: []Col{{"status", ColText}, {"severity", ColInt}, {"rule_id", ColText}, {"incident_id", ColText}, {"dedup_key", ColText}, {"ts", ColTime}}, index: idx(func(d any) map[string]any {
		a := d.(*Alert)
		return map[string]any{"status": a.Status, "severity": int64(a.Severity), "rule_id": a.RuleID, "incident_id": a.IncidentID, "dedup_key": a.DedupKey, "ts": a.LastSeen}
	})}
	KIncidents = &Kind{Name: "incidents", Cols: []Col{{"status", ColText}, {"severity", ColInt}, {"ts", ColTime}, {"number", ColInt}}, index: idx(func(d any) map[string]any {
		i := d.(*Incident)
		return map[string]any{"status": i.Status, "severity": int64(i.Severity), "ts": i.LastSeen, "number": int64(i.Number)}
	})}
	KAudit = &Kind{Name: "audit_log", Cols: []Col{{"ts", ColTime}, {"user_id", ColText}, {"action", ColText}}, index: idx(func(d any) map[string]any {
		a := d.(*AuditEntry)
		return map[string]any{"ts": a.At, "user_id": a.UserID, "action": a.Action}
	})}
	KIntel = &Kind{Name: "intel", Cols: []Col{{"ioc_type", ColText}, {"value", ColText}}, index: idx(func(d any) map[string]any {
		i := d.(*Indicator)
		return map[string]any{"ioc_type": i.Type, "value": strings.ToLower(i.Value)}
	})}
	KNotifications = &Kind{Name: "notifications", Cols: []Col{{"enabled", ColBool}}, index: idx(func(d any) map[string]any {
		return map[string]any{"enabled": d.(*Notification).Enabled}
	})}
	KSavedSearches = &Kind{Name: "saved_searches", Cols: []Col{{"user_id", ColText}}, index: idx(func(d any) map[string]any {
		return map[string]any{"user_id": d.(*SavedSearch).UserID}
	})}
	KVulns = &Kind{Name: "vulnerabilities", Cols: []Col{{"status", ColText}, {"severity", ColInt}, {"cve", ColText}, {"ts", ColTime}}, index: idx(func(d any) map[string]any {
		v := d.(*Vulnerability)
		return map[string]any{"status": v.Status, "severity": int64(v.Severity), "cve": v.CVE, "ts": v.LastSeen}
	})}
	KScans = &Kind{Name: "scans", Cols: []Col{{"collector_id", ColText}, {"ts", ColTime}}, index: idx(func(d any) map[string]any {
		r := d.(*ScanRun)
		return map[string]any{"collector_id": r.CollectorID, "ts": r.Received}
	})}
	KAssets = &Kind{Name: "assets", Cols: []Col{{"ip", ColText}, {"ts", ColTime}}, index: idx(func(d any) map[string]any {
		a := d.(*Asset)
		return map[string]any{"ip": a.IP, "ts": a.LastSeen}
	})}
	KIdentities = &Kind{Name: "identities", Cols: []Col{{"source", ColText}, {"directory", ColText}, {"privileged", ColBool}, {"upn", ColText}}, index: idx(func(d any) map[string]any {
		i := d.(*Identity)
		return map[string]any{"source": i.Source, "directory": i.Directory, "privileged": i.Privileged, "upn": strings.ToLower(i.UPN)}
	})}
	KAllowlist = &Kind{Name: "allowlist", Cols: []Col{{"value", ColText}}, index: idx(func(d any) map[string]any {
		return map[string]any{"value": d.(*AllowEntry).Value}
	})}
	// KSettings holds small key/value documents (counters, checkpoints, platform settings).
	KSettings = &Kind{Name: "settings", Cols: nil, index: idx(func(any) map[string]any { return map[string]any{} })}
)

// AllKinds lists every table (used by migrations).
var AllKinds = []*Kind{KTenants, KUsers, KAPIKeys, KCollectors, KConnectors, KRules, KAlerts, KIncidents, KAudit, KIntel, KNotifications, KSavedSearches, KVulns, KScans, KAssets, KIdentities, KAllowlist, KSettings}

func (k *Kind) hasCol(name string) bool {
	if name == "updated_at" || name == "tenant_id" || name == "id" {
		return true
	}
	for _, c := range k.Cols {
		if c.Name == name {
			return true
		}
	}
	return false
}

func (k *Kind) validate(q ListQuery) error {
	for c := range q.Eq {
		if !k.hasCol(c) {
			return fmt.Errorf("meta: %s has no indexed column %q", k.Name, c)
		}
	}
	for c := range q.In {
		if !k.hasCol(c) {
			return fmt.Errorf("meta: %s has no indexed column %q", k.Name, c)
		}
	}
	if q.TimeCol != "" && !k.hasCol(q.TimeCol) {
		return fmt.Errorf("meta: %s has no column %q", k.Name, q.TimeCol)
	}
	if q.OrderBy != "" && !k.hasCol(q.OrderBy) {
		return fmt.Errorf("meta: %s cannot order by %q", k.Name, q.OrderBy)
	}
	return nil
}

// ---------------------------------------------------------------------------
// Memory implementation

type memRow struct {
	tenant  string
	data    []byte
	index   map[string]any
	updated time.Time
}

// MemDocs is an in-memory DocStore.
type MemDocs struct {
	mu   sync.RWMutex
	rows map[string]map[string]*memRow
}

// NewMemDocs returns an empty in-memory store.
func NewMemDocs() *MemDocs { return &MemDocs{rows: map[string]map[string]*memRow{}} }

func (m *MemDocs) Put(_ context.Context, sc Scope, k *Kind, id, tenant string, doc any) error {
	if !sc.Allows(tenant) {
		return fmt.Errorf("meta: tenant %q not in scope", tenant)
	}
	b, err := json.Marshal(doc)
	if err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	t := m.rows[k.Name]
	if t == nil {
		t = map[string]*memRow{}
		m.rows[k.Name] = t
	}
	if old, ok := t[id]; ok && !sc.Allows(old.tenant) {
		return fmt.Errorf("meta: row %q not in scope", id)
	}
	t[id] = &memRow{tenant: tenant, data: b, index: k.index(doc), updated: time.Now()}
	return nil
}

func (m *MemDocs) Get(_ context.Context, sc Scope, k *Kind, id string, out any) error {
	m.mu.RLock()
	r, ok := m.rows[k.Name][id]
	m.mu.RUnlock()
	if !ok || !sc.Allows(r.tenant) {
		return ErrNotFound
	}
	return json.Unmarshal(r.data, out)
}

func (m *MemDocs) match(sc Scope, k *Kind, q ListQuery) ([]*memRow, error) {
	if err := k.validate(q); err != nil {
		return nil, err
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	var out []*memRow
	for id, r := range m.rows[k.Name] {
		if !sc.Allows(r.tenant) {
			continue
		}
		val := func(c string) any {
			switch c {
			case "tenant_id":
				return r.tenant
			case "id":
				return id
			case "updated_at":
				return r.updated
			}
			return r.index[c]
		}
		ok := true
		for c, v := range q.Eq {
			if !eqVal(val(c), v) {
				ok = false
				break
			}
		}
		for c, vs := range q.In {
			if !ok {
				break
			}
			found := false
			for _, v := range vs {
				if eqVal(val(c), v) {
					found = true
					break
				}
			}
			ok = found
		}
		if ok && q.TimeCol != "" {
			t, _ := val(q.TimeCol).(time.Time)
			if !q.From.IsZero() && t.Before(q.From) {
				ok = false
			}
			if !q.To.IsZero() && !t.Before(q.To) {
				ok = false
			}
		}
		if ok {
			out = append(out, r)
		}
	}
	ob := q.OrderBy
	if ob == "" {
		ob = "updated_at"
	}
	get := func(r *memRow) any {
		if ob == "updated_at" {
			return r.updated
		}
		if ob == "tenant_id" {
			return r.tenant
		}
		return r.index[ob]
	}
	sort.SliceStable(out, func(i, j int) bool {
		less := lessVal(get(out[i]), get(out[j]))
		if q.Desc {
			return lessVal(get(out[j]), get(out[i]))
		}
		return less
	})
	if q.Offset > 0 {
		if q.Offset >= len(out) {
			return nil, nil
		}
		out = out[q.Offset:]
	}
	if q.Limit > 0 && len(out) > q.Limit {
		out = out[:q.Limit]
	}
	return out, nil
}

func (m *MemDocs) List(_ context.Context, sc Scope, k *Kind, q ListQuery, out any) error {
	rows, err := m.match(sc, k, q)
	if err != nil {
		return err
	}
	return decodeInto(out, len(rows), func(i int) []byte { return rows[i].data })
}

func (m *MemDocs) Count(_ context.Context, sc Scope, k *Kind, q ListQuery) (int, error) {
	q.Limit, q.Offset = 0, 0
	rows, err := m.match(sc, k, q)
	return len(rows), err
}

func (m *MemDocs) Delete(_ context.Context, sc Scope, k *Kind, id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	r, ok := m.rows[k.Name][id]
	if !ok || !sc.Allows(r.tenant) {
		return ErrNotFound
	}
	delete(m.rows[k.Name], id)
	return nil
}

func (m *MemDocs) Close() {}

func eqVal(a, b any) bool {
	switch x := a.(type) {
	case int64:
		switch y := b.(type) {
		case int:
			return x == int64(y)
		case int64:
			return x == y
		case uint8:
			return x == int64(y)
		}
	case string:
		y, ok := b.(string)
		return ok && x == y
	case bool:
		y, ok := b.(bool)
		return ok && x == y
	case time.Time:
		y, ok := b.(time.Time)
		return ok && x.Equal(y)
	}
	return a == b
}

func lessVal(a, b any) bool {
	switch x := a.(type) {
	case int64:
		y, _ := b.(int64)
		return x < y
	case string:
		y, _ := b.(string)
		return x < y
	case time.Time:
		y, _ := b.(time.Time)
		return x.Before(y)
	case bool:
		y, _ := b.(bool)
		return !x && y
	}
	return false
}

// decodeInto appends n JSON documents into out (*[]T).
func decodeInto(out any, n int, data func(i int) []byte) error {
	rv := reflect.ValueOf(out)
	if rv.Kind() != reflect.Pointer || rv.Elem().Kind() != reflect.Slice {
		return errors.New("meta: out must be a pointer to a slice")
	}
	sl := rv.Elem()
	elemT := sl.Type().Elem()
	res := reflect.MakeSlice(sl.Type(), 0, n)
	for i := 0; i < n; i++ {
		p := reflect.New(elemT)
		if err := json.Unmarshal(data(i), p.Interface()); err != nil {
			return err
		}
		res = reflect.Append(res, p.Elem())
	}
	sl.Set(res)
	return nil
}
