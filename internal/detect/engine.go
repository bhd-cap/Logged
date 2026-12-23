package detect

import (
	"context"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/bhd-cap/logged/internal/query"
	"github.com/bhd-cap/logged/internal/schema"
	"github.com/bhd-cap/logged/internal/store"
)

// Detection is an engine output; the correlator turns it into an alert.
type Detection struct {
	TenantID    string              `json:"tenant_id"`
	RuleID      string              `json:"rule_id"`
	RuleName    string              `json:"rule_name"`
	Title       string              `json:"title"`
	Description string              `json:"description,omitempty"`
	Severity    uint8               `json:"severity"`
	Source      string              `json:"source"` // rule, ndr, ueba, intel, vendor:<type>
	Tactics     []string            `json:"tactics,omitempty"`
	Techniques  []string            `json:"techniques,omitempty"`
	Entities    map[string][]string `json:"entities,omitempty"`
	Events      []schema.Event      `json:"events,omitempty"` // evidence (capped)
	GroupKey    string              `json:"group_key"`
	Dedup       time.Duration       `json:"-"`
	Time        time.Time           `json:"time"`
}

const maxEvidence = 10

// Stats are engine counters.
type Stats struct {
	Events     atomic.Uint64
	Detections atomic.Uint64
	Rules      atomic.Int64
	// Suppressed counts detections an allowlist entry suppressed.
	Suppressed atomic.Uint64
}

// Engine evaluates rules and analytics. Process is safe for concurrent use.
type Engine struct {
	mu        sync.RWMutex
	byCat     map[string][]*Rule
	anyCat    []*Rule
	sched     []*Rule
	schedLast map[string]time.Time

	stateMu sync.Mutex
	thr     map[string]*thrState
	seq     map[string]*seqState
	lastGC  time.Time

	intel     atomic.Pointer[IntelSet]
	allow     atomic.Pointer[Allowlist]
	allowHits allowHits
	Analytics *Analytics
	Stats     Stats
	MaxState  int
}

type thrState struct {
	times    []time.Time
	distinct map[string]time.Time
	evidence []schema.Event
	last     time.Time
}

type seqState struct {
	step     int
	count    int
	start    time.Time
	last     time.Time
	evidence []schema.Event
}

// NewEngine returns an engine with built-in analytics enabled.
func NewEngine() *Engine {
	e := &Engine{byCat: map[string][]*Rule{}, schedLast: map[string]time.Time{}, thr: map[string]*thrState{}, seq: map[string]*seqState{},
		Analytics: NewAnalytics(), MaxState: 500_000}
	e.intel.Store(NewIntelSet(nil))
	return e
}

// SetRules replaces the active rule set.
func (e *Engine) SetRules(rules []*Rule) {
	byCat := map[string][]*Rule{}
	var anyCat, sched []*Rule
	for _, r := range rules {
		switch {
		case r.Type == "scheduled":
			sched = append(sched, r)
		case r.Category == "":
			anyCat = append(anyCat, r)
		default:
			byCat[r.Category] = append(byCat[r.Category], r)
		}
	}
	e.mu.Lock()
	e.byCat, e.anyCat, e.sched = byCat, anyCat, sched
	e.mu.Unlock()
	e.Stats.Rules.Store(int64(len(rules)))
}

// Rules returns the active rules.
func (e *Engine) Rules() []*Rule {
	e.mu.RLock()
	defer e.mu.RUnlock()
	var out []*Rule
	for _, rs := range e.byCat {
		out = append(out, rs...)
	}
	out = append(out, e.anyCat...)
	out = append(out, e.sched...)
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// SetIntel replaces the indicator set.
func (e *Engine) SetIntel(s *IntelSet) { e.intel.Store(s) }

// Intel returns the current indicator set.
func (e *Engine) Intel() *IntelSet { return e.intel.Load() }

// SetAllowlist replaces the known-good addresses.
func (e *Engine) SetAllowlist(a *Allowlist) { e.allow.Store(a) }

// Allowlist returns the current known-good addresses (may be nil).
func (e *Engine) Allowlist() *Allowlist { return e.allow.Load() }

// TakeAllowHits returns, and resets, how many detections each allowlist
// entry suppressed since the last call.
func (e *Engine) TakeAllowHits() map[string]AllowHit { return e.allowHits.take() }

// suppressed reports whether an allowlist entry covers this rule for the
// event, and counts it.
func (e *Engine) suppressed(cands []*allowEntry, ruleID string, now time.Time) bool {
	if len(cands) == 0 {
		return false
	}
	if a := allowedFor(cands, ruleID); a != nil {
		e.allowHits.add(a.e.ID, now)
		e.Stats.Suppressed.Add(1)
		return true
	}
	return false
}

func (r *Rule) appliesTo(tenant string) bool {
	return (r.TenantID == "" || r.TenantID == tenant) && !r.Disabled[tenant]
}

// Process evaluates one event and returns detections.
func (e *Engine) Process(ev *schema.Event) []Detection {
	e.Stats.Events.Add(1)
	e.mu.RLock()
	cands := e.byCat[ev.Category]
	anyCat := e.anyCat
	e.mu.RUnlock()

	// known-good addresses: allowlisted events don't alert, and don't count
	// towards thresholds
	now := time.Now()
	allowed := e.allow.Load().candidates(ev, now)
	var out []Detection
	for _, list := range [][]*Rule{cands, anyCat} {
		for _, r := range list {
			if !r.appliesTo(ev.TenantID) {
				continue
			}
			switch r.Type {
			case "match":
				if r.Filter.Match(ev) && !e.suppressed(allowed, r.ID, now) {
					out = append(out, r.detection(ev, []schema.Event{evidenceCopy(ev)}, nil))
				}
			case "threshold":
				if r.Filter.Match(ev) && !e.suppressed(allowed, r.ID, now) {
					if d, ok := e.threshold(r, ev); ok {
						out = append(out, d)
					}
				}
			case "sequence":
				if d, ok := e.sequence(r, ev); ok && !e.suppressed(allowed, r.ID, now) {
					out = append(out, d)
				}
			}
		}
	}
	for _, d := range e.intel.Load().Match(ev) {
		if !e.suppressed(allowed, d.RuleID, now) {
			out = append(out, d)
		}
	}
	for _, d := range e.Analytics.Process(ev) {
		// a security tool's own alert always comes through
		if strings.HasPrefix(d.Source, "vendor:") || !e.suppressed(allowed, d.RuleID, now) {
			out = append(out, d)
		}
	}
	if len(out) > 0 {
		e.Stats.Detections.Add(uint64(len(out)))
	}
	e.maybeGC(ev.Timestamp)
	return out
}

// evidenceCopy keeps a compact copy for window state and alert samples; the
// full raw line stays in the event store and is fetched by id.
func evidenceCopy(ev *schema.Event) schema.Event {
	c := *ev
	if len(c.Raw) > 512 {
		c.Raw = c.Raw[:512]
	}
	if len(c.Attrs) > 0 {
		a := make(map[string]string, len(c.Attrs))
		for k, v := range c.Attrs {
			a[k] = v
		}
		c.Attrs = a
	}
	return c
}

func groupKey(ev *schema.Event, fields []string) (string, map[string]string, bool) {
	vals := make([]string, len(fields))
	m := make(map[string]string, len(fields))
	any := false
	for i, f := range fields {
		v, _ := ev.Get(f)
		v = strings.ToLower(v)
		vals[i] = v
		m[f] = v
		if v != "" {
			any = true
		}
	}
	return strings.Join(vals, "|"), m, any || len(fields) == 0
}

func (e *Engine) threshold(r *Rule, ev *schema.Event) (Detection, bool) {
	t := r.Spec.Threshold
	gk, gvals, ok := groupKey(ev, t.GroupBy)
	if !ok {
		return Detection{}, false
	}
	key := ev.TenantID + "\x00" + r.ID + "\x00" + gk
	e.stateMu.Lock()
	defer e.stateMu.Unlock()
	st := e.thr[key]
	if st == nil {
		if len(e.thr) >= e.MaxState {
			return Detection{}, false
		}
		st = &thrState{}
		e.thr[key] = st
	}
	ts := ev.Timestamp
	cutoff := ts.Add(-r.Window)
	st.last = ts
	n := 0
	if t.Distinct != "" {
		v, _ := ev.Get(t.Distinct)
		if v == "" {
			return Detection{}, false
		}
		if st.distinct == nil {
			st.distinct = map[string]time.Time{}
		}
		st.distinct[strings.ToLower(v)] = ts
		for k, seen := range st.distinct {
			if seen.Before(cutoff) {
				delete(st.distinct, k)
			}
		}
		n = len(st.distinct)
	} else {
		st.times = append(st.times, ts)
		i := 0
		for i < len(st.times) && st.times[i].Before(cutoff) {
			i++
		}
		st.times = st.times[i:]
		n = len(st.times)
	}
	if len(st.evidence) < maxEvidence {
		st.evidence = append(st.evidence, evidenceCopy(ev))
	} else {
		st.evidence[len(st.evidence)-1] = evidenceCopy(ev)
	}
	if n < t.Count {
		return Detection{}, false
	}
	extra := map[string]string{"count": strconv.Itoa(n), "window": r.Spec.Threshold.Window}
	for k, v := range gvals {
		extra[k] = v
	}
	d := r.detection(ev, st.evidence, extra)
	d.GroupKey = r.ID + "|" + gk
	if t.Distinct != "" {
		d.Description = strings.TrimSpace(d.Description + "\n" + strconv.Itoa(n) + " distinct " + t.Distinct + " values within " + r.Window.String() + ".")
	} else {
		d.Description = strings.TrimSpace(d.Description + "\n" + strconv.Itoa(n) + " matching events within " + r.Window.String() + ".")
	}
	delete(e.thr, key)
	return d, true
}

func (e *Engine) sequence(r *Rule, ev *schema.Event) (Detection, bool) {
	gk, gvals, ok := groupKey(ev, r.Spec.Sequence.By)
	if !ok || gk == strings.Repeat("|", len(r.Spec.Sequence.By)-1) {
		return Detection{}, false
	}
	key := ev.TenantID + "\x00" + r.ID + "\x00" + gk
	e.stateMu.Lock()
	defer e.stateMu.Unlock()
	st := e.seq[key]
	if st != nil && ev.Timestamp.Sub(st.start) > r.Window {
		delete(e.seq, key)
		st = nil
	}
	if st == nil {
		if !r.Steps[0].Filter.Match(ev) || len(e.seq) >= e.MaxState {
			return Detection{}, false
		}
		st = &seqState{start: ev.Timestamp}
		e.seq[key] = st
	}
	cur := r.Steps[st.step]
	switch {
	case cur.Filter.Match(ev):
		st.count++
	case st.step > 0 && r.Steps[st.step-1].Filter.Match(ev):
		// still in the previous phase (e.g. more failures) — keep waiting
	default:
		return Detection{}, false
	}
	st.last = ev.Timestamp
	if len(st.evidence) < maxEvidence {
		st.evidence = append(st.evidence, evidenceCopy(ev))
	} else {
		st.evidence[len(st.evidence)-1] = evidenceCopy(ev)
	}
	if st.count >= cur.Count {
		st.step++
		st.count = 0
	}
	if st.step < len(r.Steps) {
		return Detection{}, false
	}
	d := r.detection(ev, st.evidence, gvals)
	d.GroupKey = r.ID + "|" + gk
	var steps []string
	for _, s := range r.Steps {
		steps = append(steps, s.Name)
	}
	d.Description = strings.TrimSpace(d.Description + "\nSequence " + strings.Join(steps, " → ") + " completed in " + ev.Timestamp.Sub(st.start).Round(time.Second).String() + ".")
	delete(e.seq, key)
	return d, true
}

// detection builds the output for a rule hit.
func (r *Rule) detection(ev *schema.Event, evidence []schema.Event, extra map[string]string) Detection {
	d := Detection{
		TenantID: ev.TenantID, RuleID: r.ID, RuleName: r.Name, Title: r.Title(ev, extra), Description: r.Spec.Description,
		Severity: r.Severity, Source: "rule", Tactics: r.Tactics, Techniques: r.Techniques, Dedup: r.Dedup, Time: ev.Timestamp,
	}
	d.Events = append([]schema.Event(nil), evidence...)
	d.Entities = map[string][]string{}
	if len(r.entityField) > 0 {
		vals := make([]string, 0, len(r.entityField))
		for _, f := range r.entityField {
			v, _ := ev.Get(f)
			vals = append(vals, strings.ToLower(v))
			addEntity(d.Entities, entityKind(f), v)
		}
		d.GroupKey = r.ID + "|" + strings.Join(vals, "|")
		// Natural identity entities of the triggering event help correlation
		// (e.g. an EDR alert keyed on host+hash still carries the logged-on user).
		nat := ev.Entities()
		for _, k := range []string{"user", "host"} {
			for _, v := range nat[k] {
				addEntity(d.Entities, k, v)
			}
		}
	} else {
		for _, x := range evidence {
			for k, vs := range x.Entities() {
				for _, v := range vs {
					addEntity(d.Entities, k, v)
				}
			}
		}
		gk, _, _ := groupKey(ev, []string{"host", "user", "src_ip", "dst_ip", "signature"})
		d.GroupKey = r.ID + "|" + gk
	}
	return d
}

func entityKind(field string) string {
	f, _ := schema.CanonicalField(field)
	switch f {
	case "src_ip", "dst_ip", "source_ip":
		return "ip"
	case "user", "target_user":
		return "user"
	case "host", "src_host", "dst_host":
		return "host"
	case "file_hash":
		return "hash"
	case "domain":
		return "domain"
	}
	return "other"
}

func addEntity(m map[string][]string, kind, v string) {
	v = strings.ToLower(strings.TrimSpace(v))
	if v == "" || v == "?" || len(m[kind]) >= 25 {
		return
	}
	switch kind {
	case "user":
		v = schema.NormalizeUser(v)
	case "host":
		v = schema.NormalizeHost(v)
	}
	for _, x := range m[kind] {
		if x == v {
			return
		}
	}
	m[kind] = append(m[kind], v)
}

func (e *Engine) maybeGC(now time.Time) {
	if now.Sub(e.lastGC) < time.Minute && now.After(e.lastGC) {
		return
	}
	e.stateMu.Lock()
	defer e.stateMu.Unlock()
	e.lastGC = now
	for k, st := range e.thr {
		if now.Sub(st.last) > 2*time.Hour {
			delete(e.thr, k)
		}
	}
	for k, st := range e.seq {
		if now.Sub(st.last) > 6*time.Hour {
			delete(e.seq, k)
		}
	}
	e.Analytics.gc(now)
}

// StateSize reports live window state (for metrics).
func (e *Engine) StateSize() (thresholds, sequences int) {
	e.stateMu.Lock()
	defer e.stateMu.Unlock()
	return len(e.thr), len(e.seq)
}

// RunScheduled executes due scheduled rules against the store (all tenants in one query per rule).
func (e *Engine) RunScheduled(ctx context.Context, st store.EventStore, now time.Time, force bool) []Detection {
	e.mu.RLock()
	rules := append([]*Rule(nil), e.sched...)
	e.mu.RUnlock()
	var out []Detection
	for _, r := range rules {
		e.mu.Lock()
		last := e.schedLast[r.ID]
		due := force || now.Sub(last) >= r.Sched.Interval
		if due {
			e.schedLast[r.ID] = now
		}
		e.mu.Unlock()
		if !due {
			continue
		}
		out = append(out, e.runSched(ctx, st, r, now)...)
	}
	e.Stats.Detections.Add(uint64(len(out)))
	return out
}

func (e *Engine) runSched(ctx context.Context, st store.EventStore, r *Rule, now time.Time) []Detection {
	p := r.Sched.Query.Plan()
	scope := store.Scope{From: now.Add(-r.Sched.Lookback), To: now}
	if r.TenantID != "" {
		scope.Tenants = []string{r.TenantID}
	} else {
		scope.AllTenants = true
	}
	by := append([]string{"tenant_id"}, p.By...)
	rows, err := st.Aggregate(ctx, store.AggRequest{Scope: scope, Filter: p.Filter, By: by, Aggs: p.Aggs, Limit: 5000})
	if err != nil {
		return nil
	}
	var out []Detection
	for _, row := range rows {
		tenant := row.Keys["tenant_id"]
		if r.Disabled[tenant] {
			continue
		}
		v := row.Values[r.Sched.Field]
		hit := false
		switch r.Sched.Op {
		case ">":
			hit = v > r.Sched.Threshold
		case ">=":
			hit = v >= r.Sched.Threshold
		case "<":
			hit = v < r.Sched.Threshold
		case "<=":
			hit = v <= r.Sched.Threshold
		}
		if !hit {
			continue
		}
		extra := map[string]string{r.Sched.Field: strconv.FormatFloat(v, 'f', -1, 64)}
		ev := &schema.Event{TenantID: tenant, Timestamp: now, SrcIP: row.Keys["src_ip"], DstIP: row.Keys["dst_ip"]}
		if e.suppressed(e.allow.Load().candidates(ev, time.Now()), r.ID, time.Now()) {
			continue
		}
		var gk []string
		for _, f := range p.By {
			extra[f] = row.Keys[f]
			gk = append(gk, row.Keys[f])
		}
		d := Detection{TenantID: tenant, RuleID: r.ID, RuleName: r.Name, Title: r.Title(ev, extra), Description: r.Spec.Description,
			Severity: r.Severity, Source: "rule", Tactics: r.Tactics, Techniques: r.Techniques, Dedup: r.Dedup, Time: now,
			Entities: map[string][]string{}, GroupKey: r.ID + "|" + strings.Join(gk, "|")}
		for _, f := range p.By {
			addEntity(d.Entities, entityKind(f), row.Keys[f])
		}
		d.Description = strings.TrimSpace(d.Description + "\n" + r.Sched.Field + " = " + strconv.FormatFloat(v, 'f', 0, 64) + " over " + r.Sched.Lookback.String() + ".")
		out = append(out, d)
	}
	return out
}

// Backtest runs a rule's filter over stored events (match/threshold filters, or scheduled query).
// Events matching exclude (allowlisted ones) are left out.
func Backtest(ctx context.Context, st store.EventStore, r *Rule, scope store.Scope, limit int, exclude *query.Node) (*store.SearchResult, error) {
	f := r.Filter
	if r.Type == "sequence" {
		var ors []*query.Node
		for _, s := range r.Steps {
			ors = append(ors, s.Filter)
		}
		f = query.Or(ors...)
	}
	if exclude != nil {
		f = query.And(f, query.Not(exclude))
	}
	return st.Search(ctx, store.SearchRequest{Scope: scope, Filter: f, Limit: limit})
}
