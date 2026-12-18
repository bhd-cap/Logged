// Package detect evaluates detection rules and built-in analytics against the
// event stream and emits Detections (which become alerts and incidents).
//
// Rules are YAML and Sigma-compatible in their `detection` block, so most
// public Sigma rules load unchanged (field names are mapped to Logged's schema).
// Rule types:
//
//	match      one event matches the detection
//	threshold  N matching events (or N distinct values) per group within a window
//	sequence   ordered steps per group within a window (e.g. 10 failures then a success)
//	scheduled  a pipeline query run on a schedule over stored data (e.g. 24h volume)
package detect

import (
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/bhd-cap/logged/internal/query"
	"github.com/bhd-cap/logged/internal/schema"
)

// RuleSpec is the YAML document.
type RuleSpec struct {
	ID          string            `yaml:"id"`
	Name        string            `yaml:"name"`
	Title       string            `yaml:"title"` // alert title template: "Port scan from {{src_ip}}"
	Description string            `yaml:"description"`
	Severity    string            `yaml:"severity"`
	Level       string            `yaml:"level"` // Sigma alias for severity
	Type        string            `yaml:"type"`
	Status      string            `yaml:"status"` // Sigma: stable/test/experimental/deprecated
	Enabled     *bool             `yaml:"enabled"`
	Tactics     []string          `yaml:"tactics"`
	Techniques  []string          `yaml:"techniques"`
	Tags        []string          `yaml:"tags"` // Sigma tags: attack.t1110, attack.credential_access
	LogSource   map[string]string `yaml:"logsource"`
	Detection   map[string]any    `yaml:"detection"`
	Threshold   *ThresholdSpec    `yaml:"threshold"`
	Sequence    *SequenceSpec     `yaml:"sequence"`
	Scheduled   *ScheduledSpec    `yaml:"scheduled"`
	Entities    []string          `yaml:"entities"`
	Dedup       string            `yaml:"dedup"`
	Author      string            `yaml:"author"`
	References  []string          `yaml:"references"`
	FalsePos    []string          `yaml:"falsepositives"`
}

// ThresholdSpec configures threshold rules.
type ThresholdSpec struct {
	GroupBy  []string `yaml:"group_by"`
	Count    int      `yaml:"count"`
	Distinct string   `yaml:"distinct"`
	Window   string   `yaml:"window"`
}

// SequenceStep is one ordered step.
type SequenceStep struct {
	Name      string         `yaml:"name"`
	Detection map[string]any `yaml:"detection"`
	Count     int            `yaml:"count"`
}

// SequenceSpec configures sequence rules.
type SequenceSpec struct {
	By     []string       `yaml:"by"`
	Window string         `yaml:"window"`
	Steps  []SequenceStep `yaml:"steps"`
}

// ScheduledSpec configures scheduled query rules.
type ScheduledSpec struct {
	Query     string  `yaml:"query"`     // must be a stats pipeline
	Field     string  `yaml:"field"`     // aggregate alias compared to Threshold
	Op        string  `yaml:"op"`        // >, >=, <, <=
	Threshold float64 `yaml:"threshold"` // value
	Interval  string  `yaml:"interval"`
	Lookback  string  `yaml:"lookback"`
}

// Rule is a compiled rule.
type Rule struct {
	Spec        RuleSpec
	ID          string
	TenantID    string // "" = global
	Name        string
	Type        string
	Severity    uint8
	Tactics     []string
	Techniques  []string
	Filter      *query.Node // match/threshold filter (includes logsource)
	Category    string      // logsource category for fast routing ("" = any)
	Window      time.Duration
	Dedup       time.Duration
	Steps       []compiledStep
	Sched       *compiledSched
	Disabled    map[string]bool // tenant ids where disabled
	titleTmpl   string
	entityField []string
}

type compiledStep struct {
	Name   string
	Filter *query.Node
	Count  int
}

type compiledSched struct {
	Query     *query.Query
	Field     string
	Op        string
	Threshold float64
	Interval  time.Duration
	Lookback  time.Duration
}

// Parse compiles a YAML rule.
func Parse(src []byte) (*Rule, error) {
	var spec RuleSpec
	if err := yaml.Unmarshal(src, &spec); err != nil {
		return nil, fmt.Errorf("rule yaml: %w", err)
	}
	return Compile(spec)
}

var tacticNames = map[string]string{
	"reconnaissance": "reconnaissance", "resource_development": "resource-development", "initial_access": "initial-access",
	"execution": "execution", "persistence": "persistence", "privilege_escalation": "privilege-escalation",
	"defense_evasion": "defense-evasion", "credential_access": "credential-access", "discovery": "discovery",
	"lateral_movement": "lateral-movement", "collection": "collection", "command_and_control": "command-and-control",
	"exfiltration": "exfiltration", "impact": "impact",
}

var reTechnique = regexp.MustCompile(`(?i)^t\d{4}(\.\d{3})?$`)

// Compile validates and compiles a spec.
func Compile(spec RuleSpec) (*Rule, error) {
	if spec.ID == "" {
		return nil, errors.New("rule: id is required")
	}
	if spec.Name == "" {
		spec.Name = spec.Title
	}
	if spec.Name == "" {
		return nil, errors.New("rule: name is required")
	}
	r := &Rule{Spec: spec, ID: spec.ID, Name: spec.Name, Type: strings.ToLower(spec.Type), titleTmpl: spec.Title, entityField: spec.Entities, Disabled: map[string]bool{}}
	if r.titleTmpl == "" || !strings.Contains(r.titleTmpl, "{{") {
		r.titleTmpl = spec.Name
	}
	sev := firstNonEmpty(spec.Severity, spec.Level, "medium")
	r.Severity = schema.ParseSeverity(sev)
	if r.Severity == schema.SevInfo && sev != "info" && sev != "informational" {
		return nil, fmt.Errorf("rule %s: unknown severity %q", spec.ID, sev)
	}
	// ATT&CK mapping from explicit fields or Sigma tags.
	r.Tactics = append(r.Tactics, spec.Tactics...)
	r.Techniques = append(r.Techniques, spec.Techniques...)
	for _, t := range spec.Tags {
		t = strings.ToLower(strings.TrimPrefix(strings.ToLower(t), "attack."))
		if reTechnique.MatchString(t) {
			r.Techniques = append(r.Techniques, strings.ToUpper(t))
		} else if name, ok := tacticNames[strings.ReplaceAll(t, "-", "_")]; ok {
			r.Tactics = append(r.Tactics, name)
		}
	}
	r.Tactics = uniq(r.Tactics)
	r.Techniques = uniq(r.Techniques)

	var err error
	if r.Dedup, err = parseDur(spec.Dedup, time.Hour); err != nil {
		return nil, fmt.Errorf("rule %s: dedup: %w", spec.ID, err)
	}
	if r.Type == "" {
		switch {
		case spec.Threshold != nil:
			r.Type = "threshold"
		case spec.Sequence != nil:
			r.Type = "sequence"
		case spec.Scheduled != nil:
			r.Type = "scheduled"
		default:
			r.Type = "match"
		}
	}
	logsrc, cat := logSourceFilter(spec.LogSource)
	r.Category = cat
	switch r.Type {
	case "match", "threshold":
		f, err := CompileDetection(spec.Detection)
		if err != nil {
			return nil, fmt.Errorf("rule %s: %w", spec.ID, err)
		}
		r.Filter = query.And(logsrc, f)
		if r.Type == "threshold" {
			t := spec.Threshold
			if t == nil || t.Count <= 0 {
				return nil, fmt.Errorf("rule %s: threshold.count is required", spec.ID)
			}
			if r.Window, err = parseDur(t.Window, 5*time.Minute); err != nil {
				return nil, fmt.Errorf("rule %s: window: %w", spec.ID, err)
			}
		}
	case "sequence":
		s := spec.Sequence
		if s == nil || len(s.Steps) < 2 {
			return nil, fmt.Errorf("rule %s: sequence needs at least two steps", spec.ID)
		}
		if len(s.By) == 0 {
			return nil, fmt.Errorf("rule %s: sequence.by is required", spec.ID)
		}
		if r.Window, err = parseDur(s.Window, 15*time.Minute); err != nil {
			return nil, fmt.Errorf("rule %s: window: %w", spec.ID, err)
		}
		for i, st := range s.Steps {
			f, err := CompileDetection(st.Detection)
			if err != nil {
				return nil, fmt.Errorf("rule %s step %d: %w", spec.ID, i+1, err)
			}
			n := st.Count
			if n <= 0 {
				n = 1
			}
			r.Steps = append(r.Steps, compiledStep{Name: firstNonEmpty(st.Name, "step"+strconv.Itoa(i+1)), Filter: query.And(logsrc, f), Count: n})
		}
	case "scheduled":
		s := spec.Scheduled
		if s == nil || s.Query == "" {
			return nil, fmt.Errorf("rule %s: scheduled.query is required", spec.ID)
		}
		q, err := query.Parse(s.Query)
		if err != nil {
			return nil, fmt.Errorf("rule %s: %w", spec.ID, err)
		}
		if q.Plan().Kind != query.PlanStats {
			return nil, fmt.Errorf("rule %s: scheduled query must use | stats", spec.ID)
		}
		cs := &compiledSched{Query: q, Field: s.Field, Op: firstNonEmpty(s.Op, ">"), Threshold: s.Threshold}
		if cs.Field == "" {
			cs.Field = q.Plan().Aggs[0].Alias
		}
		if cs.Interval, err = parseDur(s.Interval, time.Hour); err != nil {
			return nil, err
		}
		if cs.Lookback, err = parseDur(s.Lookback, cs.Interval); err != nil {
			return nil, err
		}
		switch cs.Op {
		case ">", ">=", "<", "<=":
		default:
			return nil, fmt.Errorf("rule %s: bad op %q", spec.ID, cs.Op)
		}
		r.Sched = cs
		r.Filter = q.Filter
	default:
		return nil, fmt.Errorf("rule %s: unknown type %q", spec.ID, spec.Type)
	}
	if r.Type == "threshold" {
		for _, f := range spec.Threshold.GroupBy {
			if _, ok := schema.CanonicalField(f); !ok && !strings.HasPrefix(f, "attrs.") {
				// attributes are fine; nothing to validate
				_ = ok
			}
		}
	}
	return r, nil
}

// logSourceFilter turns `logsource: {category: firewall, product: checkpoint}` into a filter.
// Sigma categories are mapped onto Logged categories where they differ.
func logSourceFilter(ls map[string]string) (*query.Node, string) {
	if len(ls) == 0 {
		return query.True(), ""
	}
	var nodes []*query.Node
	cat := ""
	for k, v := range ls {
		k, v = strings.ToLower(k), strings.ToLower(v)
		switch k {
		case "category":
			mapped := map[string]string{"firewall": schema.CatNetwork, "process_creation": schema.CatEndpoint, "dns_query": schema.CatDNS,
				"dns": schema.CatDNS, "proxy": schema.CatWeb, "webserver": schema.CatWeb, "network_connection": schema.CatNetwork,
				"authentication": schema.CatAuthentication, "file_event": schema.CatEndpoint}[v]
			if mapped == "" {
				mapped = v
			}
			cat = mapped
			n, _ := query.NewCmp("category", query.CmpEq, mapped)
			nodes = append(nodes, n)
		case "product":
			prods := map[string][]string{"windows": {"windows"}, "linux": {"linux"}, "zeek": {"zeek"}, "checkpoint": {"checkpoint"},
				"fortinet": {"fortinet"}, "paloalto": {"paloalto"}, "cisco": {"cisco_asa", "meraki"}, "azure": {"entra_id", "m365"},
				"m365": {"m365"}, "entra": {"entra_id"}, "suricata": {"suricata"}}[v]
			if prods == nil {
				prods = []string{v}
			}
			var ors []*query.Node
			for _, p := range prods {
				n, _ := query.NewCmp("source_type", query.CmpEq, p)
				ors = append(ors, n)
			}
			nodes = append(nodes, query.Or(ors...))
		case "service":
			if v == "security" || v == "sysmon" || v == "system" {
				n, _ := query.NewCmp("attrs.channel", query.CmpContains, v)
				nodes = append(nodes, n)
			}
		case "source_type":
			n, _ := query.NewCmp("source_type", query.CmpEq, v)
			nodes = append(nodes, n)
		}
	}
	return query.And(nodes...), cat
}

func parseDur(s string, def time.Duration) (time.Duration, error) {
	if strings.TrimSpace(s) == "" {
		return def, nil
	}
	d, err := query.ParseDuration(s)
	if err != nil {
		return 0, err
	}
	if d <= 0 {
		return 0, errors.New("duration must be positive")
	}
	return d, nil
}

func firstNonEmpty(v ...string) string {
	for _, s := range v {
		if s != "" {
			return s
		}
	}
	return ""
}

func uniq(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		if s != "" && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	sort.Strings(out)
	return out
}

// Title renders the alert title template with event values.
func (r *Rule) Title(e *schema.Event, extra map[string]string) string {
	t := r.titleTmpl
	for {
		i := strings.Index(t, "{{")
		if i < 0 {
			break
		}
		j := strings.Index(t[i:], "}}")
		if j < 0 {
			break
		}
		field := strings.TrimSpace(t[i+2 : i+j])
		val := extra[field]
		if val == "" && e != nil {
			val, _ = e.Get(field)
		}
		if val == "" {
			val = "?"
		}
		t = t[:i] + val + t[i+j+2:]
	}
	return t
}
