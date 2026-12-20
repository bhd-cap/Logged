package detect

import (
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"unicode"

	"github.com/bhd-cap/logged/internal/query"
)

// sigmaFields maps common Sigma (Windows/Sysmon/ECS) field names onto Logged fields.
var sigmaFields = map[string]string{
	"eventid": "signature_id", "image": "process", "newprocessname": "process", "commandline": "command_line",
	"parentimage": "attrs.parent_process", "parentprocessname": "attrs.parent_process", "parentcommandline": "attrs.parent_command_line",
	"user": "user", "subjectusername": "user", "targetusername": "user", "accountname": "user",
	"computer": "host", "computername": "host", "hostname": "host", "workstationname": "src_host",
	"sourceip": "src_ip", "ipaddress": "src_ip", "src_ip": "src_ip", "destinationip": "dst_ip", "dst_ip": "dst_ip",
	"sourceport": "src_port", "destinationport": "dst_port", "dst_port": "dst_port", "src_port": "src_port",
	"queryname": "domain", "query": "domain", "targetfilename": "file_path", "hashes": "file_hash", "sha256": "file_hash",
	"channel": "attrs.channel", "logontype": "attrs.logon_type", "servicename": "attrs.service_name",
	"imagepath": "process", "servicefilename": "process", "taskname": "attrs.task_name", "groupname": "attrs.group",
	"c-uri": "url", "cs-uri": "url", "r-dns": "domain", "cs-host": "domain", "c-useragent": "attrs.user_agent",
	"destinationhostname": "dst_host",
}

func mapField(f string) string {
	if m, ok := sigmaFields[strings.ToLower(f)]; ok {
		return m
	}
	return f
}

// CompileDetection compiles a Sigma-style detection block.
func CompileDetection(det map[string]any) (*query.Node, error) {
	if len(det) == 0 {
		return nil, errors.New("detection is empty")
	}
	cond, _ := det["condition"].(string)
	if cond == "" {
		if c, ok := det["condition"].([]any); ok && len(c) > 0 {
			var parts []string
			for _, x := range c {
				parts = append(parts, "("+fmt.Sprint(x)+")")
			}
			cond = strings.Join(parts, " or ")
		}
	}
	sels := map[string]*query.Node{}
	var names []string
	for name, v := range det {
		if name == "condition" || name == "timeframe" {
			continue
		}
		n, err := compileSelection(v)
		if err != nil {
			return nil, fmt.Errorf("selection %q: %w", name, err)
		}
		sels[name] = n
		names = append(names, name)
	}
	sort.Strings(names)
	if cond == "" {
		if len(names) != 1 {
			return nil, errors.New("condition is required when there is more than one selection")
		}
		cond = names[0]
	}
	p := &condParser{toks: tokenizeCond(cond), sels: sels, names: names}
	n, err := p.parseOr()
	if err != nil {
		return nil, err
	}
	if p.pos < len(p.toks) {
		return nil, fmt.Errorf("condition: unexpected %q", p.toks[p.pos])
	}
	return n, nil
}

func compileSelection(v any) (*query.Node, error) {
	switch t := v.(type) {
	case map[string]any:
		return compileMap(t)
	case []any:
		var ors []*query.Node
		for _, item := range t {
			switch it := item.(type) {
			case map[string]any:
				n, err := compileMap(it)
				if err != nil {
					return nil, err
				}
				ors = append(ors, n)
			default: // keyword list
				ors = append(ors, keywordNode(fmt.Sprint(it)))
			}
		}
		if len(ors) == 0 {
			return nil, errors.New("empty list")
		}
		return query.Or(ors...), nil
	case string:
		return keywordNode(t), nil
	}
	return nil, fmt.Errorf("unsupported selection type %T", v)
}

func keywordNode(s string) *query.Node {
	return query.Text(strings.Trim(s, "*"))
}

func compileMap(m map[string]any) (*query.Node, error) {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var ands []*query.Node
	for _, key := range keys {
		parts := strings.Split(key, "|")
		field := mapField(parts[0])
		mods := parts[1:]
		all := false
		var cmp query.Cmp = -1
		for _, mod := range mods {
			switch strings.ToLower(mod) {
			case "contains":
				cmp = query.CmpContains
			case "startswith":
				cmp = query.CmpStartsWith
			case "endswith":
				cmp = query.CmpEndsWith
			case "re":
				cmp = query.CmpRegex
			case "cidr":
				cmp = query.CmpCIDR
			case "gt":
				cmp = query.CmpGt
			case "gte":
				cmp = query.CmpGte
			case "lt":
				cmp = query.CmpLt
			case "lte":
				cmp = query.CmpLte
			case "exists":
				cmp = query.CmpExists
			case "all":
				all = true
			case "i", "windash", "cased":
				// case-insensitive is the default; windash/cased are accepted but not special-cased
			default:
				return nil, fmt.Errorf("unsupported modifier %q", mod)
			}
		}
		var vals []any
		switch v := m[key].(type) {
		case []any:
			vals = v
		default:
			vals = []any{v}
		}
		var nodes []*query.Node
		for _, raw := range vals {
			n, err := valueToNode(field, cmp, raw)
			if err != nil {
				return nil, err
			}
			nodes = append(nodes, n)
		}
		if len(nodes) == 0 {
			continue
		}
		if all {
			ands = append(ands, query.And(nodes...))
		} else {
			ands = append(ands, query.Or(nodes...))
		}
	}
	return query.And(ands...), nil
}

func valueToNode(field string, cmp query.Cmp, raw any) (*query.Node, error) {
	if raw == nil {
		n, err := query.NewCmp(field, query.CmpExists, "")
		if err != nil {
			return nil, err
		}
		return query.Not(n), nil
	}
	var s string
	switch v := raw.(type) {
	case string:
		s = v
	case int:
		s = strconv.Itoa(v)
	case float64:
		s = strconv.FormatFloat(v, 'f', -1, 64)
	case bool:
		s = strconv.FormatBool(v)
	default:
		s = fmt.Sprint(v)
	}
	if cmp == query.CmpExists {
		n, err := query.NewCmp(field, query.CmpExists, "")
		if err != nil {
			return nil, err
		}
		if strings.EqualFold(s, "false") {
			return query.Not(n), nil
		}
		return n, nil
	}
	if cmp == -1 {
		// Plain value: Sigma wildcards * and ? apply.
		if strings.ContainsAny(s, "*?") {
			return query.NewCmp(field, query.CmpWildcard, s)
		}
		return query.NewCmp(field, query.CmpEq, s)
	}
	return query.NewCmp(field, cmp, s)
}

// ---------------------------------------------------------------------------
// condition expressions: and / or / not / ( ) / 1 of x* / all of x* / 1 of them

func tokenizeCond(s string) []string {
	var toks []string
	var cur strings.Builder
	flush := func() {
		if cur.Len() > 0 {
			toks = append(toks, cur.String())
			cur.Reset()
		}
	}
	for _, r := range s {
		switch {
		case r == '(' || r == ')':
			flush()
			toks = append(toks, string(r))
		case unicode.IsSpace(r):
			flush()
		default:
			cur.WriteRune(r)
		}
	}
	flush()
	return toks
}

type condParser struct {
	toks  []string
	pos   int
	sels  map[string]*query.Node
	names []string
}

func (p *condParser) peek() string {
	if p.pos < len(p.toks) {
		return strings.ToLower(p.toks[p.pos])
	}
	return ""
}

func (p *condParser) parseOr() (*query.Node, error) {
	l, err := p.parseAnd()
	if err != nil {
		return nil, err
	}
	nodes := []*query.Node{l}
	for p.peek() == "or" {
		p.pos++
		r, err := p.parseAnd()
		if err != nil {
			return nil, err
		}
		nodes = append(nodes, r)
	}
	return query.Or(nodes...), nil
}

func (p *condParser) parseAnd() (*query.Node, error) {
	l, err := p.parseNot()
	if err != nil {
		return nil, err
	}
	nodes := []*query.Node{l}
	for p.peek() == "and" {
		p.pos++
		r, err := p.parseNot()
		if err != nil {
			return nil, err
		}
		nodes = append(nodes, r)
	}
	return query.And(nodes...), nil
}

func (p *condParser) parseNot() (*query.Node, error) {
	if p.peek() == "not" {
		p.pos++
		n, err := p.parseNot()
		if err != nil {
			return nil, err
		}
		return query.Not(n), nil
	}
	return p.parseAtom()
}

func (p *condParser) parseAtom() (*query.Node, error) {
	t := p.peek()
	switch {
	case t == "":
		return nil, errors.New("condition: unexpected end")
	case t == "(":
		p.pos++
		n, err := p.parseOr()
		if err != nil {
			return nil, err
		}
		if p.peek() != ")" {
			return nil, errors.New("condition: missing )")
		}
		p.pos++
		return n, nil
	case t == "1" || t == "all" || t == "any":
		quant := t
		p.pos++
		if p.peek() != "of" {
			return nil, errors.New("condition: expected 'of'")
		}
		p.pos++
		target := p.toks[min(p.pos, len(p.toks)-1)]
		p.pos++
		var picked []*query.Node
		for _, name := range p.names {
			if target == "them" || matchGlob(target, name) {
				picked = append(picked, p.sels[name])
			}
		}
		if len(picked) == 0 {
			return nil, fmt.Errorf("condition: %q matches no selection", target)
		}
		if quant == "all" {
			return query.And(picked...), nil
		}
		return query.Or(picked...), nil
	}
	name := p.toks[p.pos]
	n, ok := p.sels[name]
	if !ok {
		return nil, fmt.Errorf("condition: unknown selection %q", name)
	}
	p.pos++
	return n, nil
}

func matchGlob(pattern, s string) bool {
	if strings.HasSuffix(pattern, "*") {
		return strings.HasPrefix(s, strings.TrimSuffix(pattern, "*"))
	}
	return pattern == s
}
