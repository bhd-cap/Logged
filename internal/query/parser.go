package query

import (
	"strconv"
	"strings"
	"time"
	"unicode"
)

// Agg is one aggregation in a stats/timechart command.
type Agg struct {
	Func  string `json:"func"` // count, sum, avg, min, max, dc
	Field string `json:"field,omitempty"`
	Alias string `json:"alias"`
}

// Command is a pipeline stage.
type Command struct {
	Kind   string        `json:"kind"` // stats, sort, limit, fields, timechart
	Aggs   []Agg         `json:"aggs,omitempty"`
	By     []string      `json:"by,omitempty"`
	Sort   []SortKey     `json:"sort,omitempty"`
	Limit  int           `json:"limit,omitempty"`
	Fields []string      `json:"fields,omitempty"`
	Span   time.Duration `json:"span,omitempty"`
}

// SortKey orders results.
type SortKey struct {
	Field string `json:"field"`
	Desc  bool   `json:"desc"`
}

// Query is a parsed query string.
type Query struct {
	Filter   *Node
	Commands []Command
	Source   string
}

// Plan kinds.
const (
	PlanSearch    = "search"
	PlanStats     = "stats"
	PlanTimechart = "timechart"
)

// Plan is the executable shape of a query.
type Plan struct {
	Kind   string
	Filter *Node
	Aggs   []Agg
	By     []string
	Sort   []SortKey
	Limit  int
	Fields []string
	Span   time.Duration
}

// Plan reduces the pipeline into a single executable plan.
func (q *Query) Plan() Plan {
	p := Plan{Kind: PlanSearch, Filter: q.Filter}
	for _, c := range q.Commands {
		switch c.Kind {
		case "stats":
			p.Kind, p.Aggs, p.By = PlanStats, c.Aggs, c.By
		case "timechart":
			p.Kind, p.Aggs, p.By, p.Span = PlanTimechart, c.Aggs, c.By, c.Span
		case "sort":
			p.Sort = c.Sort
		case "limit":
			p.Limit = c.Limit
		case "fields":
			p.Fields = c.Fields
		}
	}
	return p
}

// Parse parses a full query string.
func Parse(s string) (*Query, error) {
	p := &parser{s: s}
	q := &Query{Source: s}
	filter, err := p.parseOr()
	if err != nil {
		return nil, err
	}
	p.skipSpace()
	q.Filter = filter
	for p.peek() == '|' {
		p.pos++
		cmds, err := p.parseCommand()
		if err != nil {
			return nil, err
		}
		q.Commands = append(q.Commands, cmds...)
		p.skipSpace()
	}
	if !p.eof() {
		return nil, &Error{Pos: p.pos, Msg: "unexpected " + strconv.Quote(string(p.peek()))}
	}
	return q, nil
}

// ParseFilter parses only a filter expression (no pipes allowed).
func ParseFilter(s string) (*Node, error) {
	q, err := Parse(s)
	if err != nil {
		return nil, err
	}
	if len(q.Commands) > 0 {
		return nil, &Error{Msg: "pipeline commands are not allowed here"}
	}
	return q.Filter, nil
}

type parser struct {
	s   string
	pos int
}

func (p *parser) eof() bool { return p.pos >= len(p.s) }
func (p *parser) peek() byte {
	if p.eof() {
		return 0
	}
	return p.s[p.pos]
}
func (p *parser) skipSpace() {
	for !p.eof() && unicode.IsSpace(rune(p.s[p.pos])) {
		p.pos++
	}
}

// keyword checks for a case-insensitive keyword followed by a boundary.
func (p *parser) keyword(kw string) bool {
	p.skipSpace()
	end := p.pos + len(kw)
	if end > len(p.s) || !strings.EqualFold(p.s[p.pos:end], kw) {
		return false
	}
	if end < len(p.s) {
		c := p.s[end]
		if !unicode.IsSpace(rune(c)) && c != '(' && c != '"' && c != '-' {
			return false
		}
	}
	p.pos = end
	return true
}

func (p *parser) parseOr() (*Node, error) {
	left, err := p.parseAnd()
	if err != nil {
		return nil, err
	}
	nodes := []*Node{left}
	for p.keyword("OR") {
		right, err := p.parseAnd()
		if err != nil {
			return nil, err
		}
		nodes = append(nodes, right)
	}
	return Or(nodes...), nil
}

func (p *parser) parseAnd() (*Node, error) {
	var nodes []*Node
	for {
		p.skipSpace()
		if p.eof() || p.peek() == ')' || p.peek() == '|' {
			break
		}
		save := p.pos
		if p.keyword("OR") {
			p.pos = save
			break
		}
		p.keyword("AND")
		n, err := p.parseUnary()
		if err != nil {
			return nil, err
		}
		nodes = append(nodes, n)
	}
	if len(nodes) == 0 {
		return True(), nil
	}
	return And(nodes...), nil
}

func (p *parser) parseUnary() (*Node, error) {
	p.skipSpace()
	if p.keyword("NOT") {
		n, err := p.parseUnary()
		if err != nil {
			return nil, err
		}
		return Not(n), nil
	}
	if p.peek() == '-' && p.pos+1 < len(p.s) && !unicode.IsSpace(rune(p.s[p.pos+1])) && !unicode.IsDigit(rune(p.s[p.pos+1])) {
		p.pos++
		n, err := p.parseUnary()
		if err != nil {
			return nil, err
		}
		return Not(n), nil
	}
	if p.peek() == '(' {
		p.pos++
		n, err := p.parseOr()
		if err != nil {
			return nil, err
		}
		p.skipSpace()
		if p.peek() != ')' {
			return nil, &Error{Pos: p.pos, Msg: "missing )"}
		}
		p.pos++
		return n, nil
	}
	if p.peek() == '*' && (p.pos+1 >= len(p.s) || unicode.IsSpace(rune(p.s[p.pos+1])) || p.s[p.pos+1] == '|') {
		p.pos++
		return True(), nil
	}
	return p.parseTerm()
}

func isFieldChar(c byte) bool {
	return c == '_' || c == '.' || c == '@' || c == '-' || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
}

func (p *parser) parseTerm() (*Node, error) {
	start := p.pos
	if p.peek() == '"' {
		s, err := p.quoted()
		if err != nil {
			return nil, err
		}
		return Text(s), nil
	}
	for !p.eof() && isFieldChar(p.peek()) {
		p.pos++
	}
	ident := p.s[start:p.pos]
	// Field comparison?
	op := ""
	for _, cand := range []string{"=~", "!=", ">=", "<=", ":", "=", ">", "<"} {
		if strings.HasPrefix(p.s[p.pos:], cand) && ident != "" {
			op = cand
			break
		}
	}
	if op == "" {
		// free text word: read until whitespace / paren / pipe
		for !p.eof() && !unicode.IsSpace(rune(p.peek())) && p.peek() != ')' && p.peek() != '(' && p.peek() != '|' {
			p.pos++
		}
		w := p.s[start:p.pos]
		if w == "" {
			return nil, &Error{Pos: p.pos, Msg: "unexpected " + strconv.Quote(string(p.peek()))}
		}
		return Text(w), nil
	}
	p.pos += len(op)
	field := ident
	if op == "=~" {
		v, err := p.value()
		if err != nil {
			return nil, err
		}
		return NewCmp(field, CmpRegex, v)
	}
	// Value list: field:(a OR b c)
	p.skipSpace()
	if (op == ":" || op == "=" || op == "!=") && p.peek() == '(' {
		p.pos++
		var nodes []*Node
		for {
			p.skipSpace()
			if p.peek() == ')' {
				p.pos++
				break
			}
			if p.eof() {
				return nil, &Error{Pos: p.pos, Msg: "missing ) in value list"}
			}
			if p.keyword("OR") || p.keyword(",") {
				continue
			}
			if p.peek() == ',' {
				p.pos++
				continue
			}
			v, quoted, err := p.valueQ()
			if err != nil {
				return nil, err
			}
			n, err := valueNode(field, v, quoted)
			if err != nil {
				return nil, err
			}
			nodes = append(nodes, n)
		}
		n := Or(nodes...)
		if op == "!=" {
			return Not(n), nil
		}
		return n, nil
	}
	v, quoted, err := p.valueQ()
	if err != nil {
		return nil, err
	}
	switch op {
	case ">":
		return NewCmp(field, CmpGt, v)
	case ">=":
		return NewCmp(field, CmpGte, v)
	case "<":
		return NewCmp(field, CmpLt, v)
	case "<=":
		return NewCmp(field, CmpLte, v)
	case "!=":
		n, err := valueNode(field, v, quoted)
		if err != nil {
			return nil, err
		}
		return Not(n), nil
	}
	return valueNode(field, v, quoted)
}

// valueNode decides the comparison for field:value.
func valueNode(field, v string, quoted bool) (*Node, error) {
	if !quoted {
		if v == "*" {
			return NewCmp(field, CmpExists, "")
		}
		if strings.ContainsAny(v, "*?") {
			inner := strings.Trim(v, "*")
			switch {
			case strings.HasPrefix(v, "*") && strings.HasSuffix(v, "*") && !strings.ContainsAny(inner, "*?") && inner != "":
				return NewCmp(field, CmpContains, inner)
			case strings.HasSuffix(v, "*") && !strings.ContainsAny(v[:len(v)-1], "*?"):
				return NewCmp(field, CmpStartsWith, v[:len(v)-1])
			case strings.HasPrefix(v, "*") && !strings.ContainsAny(v[1:], "*?"):
				return NewCmp(field, CmpEndsWith, v[1:])
			}
			return NewCmp(field, CmpWildcard, v)
		}
		if strings.Contains(v, "/") {
			if _, err := parseCIDRLoose(v); err == nil {
				return NewCmp(field, CmpCIDR, v)
			}
		}
	}
	return NewCmp(field, CmpEq, v)
}

func (p *parser) quoted() (string, error) {
	q := p.peek()
	p.pos++
	var b strings.Builder
	for !p.eof() {
		c := p.s[p.pos]
		if c == '\\' && p.pos+1 < len(p.s) {
			p.pos++
			nc := p.s[p.pos]
			switch nc {
			case 'n':
				b.WriteByte('\n')
			case 't':
				b.WriteByte('\t')
			default:
				if nc != q && nc != '\\' {
					b.WriteByte('\\') // keep regex escapes like \d intact
				}
				b.WriteByte(nc)
			}
			p.pos++
			continue
		}
		if c == q {
			p.pos++
			return b.String(), nil
		}
		b.WriteByte(c)
		p.pos++
	}
	return "", &Error{Pos: p.pos, Msg: "unterminated string"}
}

func (p *parser) value() (string, error) {
	v, _, err := p.valueQ()
	return v, err
}

func (p *parser) valueQ() (string, bool, error) {
	p.skipSpace()
	if p.peek() == '"' || p.peek() == '\'' {
		s, err := p.quoted()
		return s, true, err
	}
	start := p.pos
	for !p.eof() && !unicode.IsSpace(rune(p.peek())) && p.peek() != ')' && p.peek() != '(' && p.peek() != '|' && p.peek() != ',' {
		p.pos++
	}
	if p.pos == start {
		return "", false, &Error{Pos: p.pos, Msg: "missing value"}
	}
	return p.s[start:p.pos], false, nil
}

// ---------------------------------------------------------------------------
// pipeline commands

func (p *parser) ident() string {
	p.skipSpace()
	start := p.pos
	for !p.eof() && isFieldChar(p.peek()) {
		p.pos++
	}
	return p.s[start:p.pos]
}

func (p *parser) parseCommand() ([]Command, error) {
	name := strings.ToLower(p.ident())
	switch name {
	case "stats":
		aggs, err := p.parseAggs()
		if err != nil {
			return nil, err
		}
		by := p.parseBy()
		return []Command{{Kind: "stats", Aggs: aggs, By: by}}, nil
	case "timechart":
		span := time.Duration(0)
		p.skipSpace()
		if strings.HasPrefix(strings.ToLower(p.s[p.pos:]), "span=") {
			p.pos += 5
			v, err := p.value()
			if err != nil {
				return nil, err
			}
			d, err := ParseDuration(v)
			if err != nil || d <= 0 {
				return nil, &Error{Pos: p.pos, Msg: "bad span " + v}
			}
			span = d
		}
		p.skipSpace()
		var aggs []Agg
		if !p.eof() && p.peek() != '|' && !p.keywordPeek("by") {
			var err error
			aggs, err = p.parseAggs()
			if err != nil {
				return nil, err
			}
		}
		if len(aggs) == 0 {
			aggs = []Agg{{Func: "count", Alias: "count"}}
		}
		by := p.parseBy()
		if len(by) > 1 {
			return nil, &Error{Pos: p.pos, Msg: "timechart supports one 'by' field"}
		}
		return []Command{{Kind: "timechart", Aggs: aggs, By: by, Span: span}}, nil
	case "top", "rare":
		n := 10
		p.skipSpace()
		if c := p.peek(); c >= '0' && c <= '9' {
			v, _ := p.value()
			n, _ = strconv.Atoi(v)
		}
		var fields []string
		for {
			f := p.ident()
			if f == "" {
				break
			}
			fields = append(fields, canonical(f))
			p.skipSpace()
			if p.peek() == ',' {
				p.pos++
				continue
			}
			if p.keyword("by") {
				continue
			}
			break
		}
		if len(fields) == 0 {
			return nil, &Error{Pos: p.pos, Msg: name + " needs a field"}
		}
		return []Command{
			{Kind: "stats", Aggs: []Agg{{Func: "count", Alias: "count"}}, By: fields},
			{Kind: "sort", Sort: []SortKey{{Field: "count", Desc: name == "top"}}},
			{Kind: "limit", Limit: n},
		}, nil
	case "sort":
		var keys []SortKey
		for {
			p.skipSpace()
			desc := false
			if p.peek() == '-' {
				desc = true
				p.pos++
			} else if p.peek() == '+' {
				p.pos++
			}
			f := p.ident()
			if f == "" {
				break
			}
			if p.keyword("desc") {
				desc = true
			} else {
				p.keyword("asc")
			}
			keys = append(keys, SortKey{Field: canonicalOrAlias(f), Desc: desc})
			p.skipSpace()
			if p.peek() == ',' {
				p.pos++
				continue
			}
			break
		}
		if len(keys) == 0 {
			return nil, &Error{Pos: p.pos, Msg: "sort needs a field"}
		}
		return []Command{{Kind: "sort", Sort: keys}}, nil
	case "limit", "head":
		v, err := p.value()
		if err != nil {
			return nil, err
		}
		n, err := strconv.Atoi(v)
		if err != nil || n <= 0 {
			return nil, &Error{Pos: p.pos, Msg: "bad limit " + v}
		}
		return []Command{{Kind: "limit", Limit: n}}, nil
	case "fields", "table":
		var fs []string
		for {
			f := p.ident()
			if f == "" {
				break
			}
			fs = append(fs, canonical(f))
			p.skipSpace()
			if p.peek() == ',' {
				p.pos++
			}
		}
		return []Command{{Kind: "fields", Fields: fs}}, nil
	case "":
		return nil, &Error{Pos: p.pos, Msg: "missing command after |"}
	}
	return nil, &Error{Pos: p.pos, Msg: "unknown command " + strconv.Quote(name)}
}

func (p *parser) keywordPeek(kw string) bool {
	save := p.pos
	ok := p.keyword(kw)
	p.pos = save
	return ok
}

var aggFuncs = map[string]string{"count": "count", "sum": "sum", "avg": "avg", "mean": "avg", "min": "min", "max": "max",
	"dc": "dc", "distinct_count": "dc", "uniq": "dc"}

func (p *parser) parseAggs() ([]Agg, error) {
	var aggs []Agg
	for {
		p.skipSpace()
		if p.eof() || p.peek() == '|' || p.keywordPeek("by") {
			break
		}
		fn := strings.ToLower(p.ident())
		canon, ok := aggFuncs[fn]
		if !ok {
			return nil, &Error{Pos: p.pos, Msg: "unknown aggregation " + strconv.Quote(fn)}
		}
		a := Agg{Func: canon}
		p.skipSpace()
		if p.peek() == '(' {
			p.pos++
			f := p.ident()
			p.skipSpace()
			if p.peek() != ')' {
				return nil, &Error{Pos: p.pos, Msg: "missing ) in aggregation"}
			}
			p.pos++
			if f != "" {
				a.Field = canonical(f)
			}
		}
		if a.Func != "count" && a.Field == "" {
			return nil, &Error{Pos: p.pos, Msg: fn + "() needs a field"}
		}
		a.Alias = a.Func
		if a.Field != "" {
			a.Alias = a.Func + "_" + strings.ReplaceAll(a.Field, ".", "_")
		}
		if p.keyword("as") {
			a.Alias = p.ident()
		}
		aggs = append(aggs, a)
		p.skipSpace()
		if p.peek() == ',' {
			p.pos++
		}
	}
	if len(aggs) == 0 {
		return nil, &Error{Pos: p.pos, Msg: "stats needs at least one aggregation"}
	}
	return aggs, nil
}

func (p *parser) parseBy() []string {
	if !p.keyword("by") {
		return nil
	}
	var by []string
	for {
		f := p.ident()
		if f == "" {
			break
		}
		by = append(by, canonical(f))
		p.skipSpace()
		if p.peek() == ',' {
			p.pos++
			continue
		}
		// allow space separated fields
		if c := p.peek(); c != 0 && c != '|' && isFieldChar(c) {
			continue
		}
		break
	}
	return by
}

func canonical(f string) string {
	name, isCol := schemaCanonical(f)
	if isCol {
		return name
	}
	return "attrs." + name
}

func canonicalOrAlias(f string) string {
	if name, isCol := schemaCanonical(f); isCol {
		return name
	}
	return f // could be an aggregation alias such as "count"
}
