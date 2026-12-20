// Package query implements Logged's search language.
//
// Filter syntax (KQL/Lucene-like):
//
//	src_ip:10.0.0.0/8 AND action:deny NOT dst_port:(80 OR 443)
//	user:adm* outcome:failure "password spray"   (implicit AND, free text)
//	bytes_out>=1000000  severity>3  domain=~"^[a-z0-9]{30,}\."  host:*
//	-category:dns                                 (leading '-' negates)
//
// Pipeline commands (SPL-like):
//
//	| stats count(), sum(bytes_out), dc(dst_port) by src_ip
//	| top 10 dst_port      | rare 5 user
//	| sort -count          | limit 50      | fields ts, src_ip, message
//	| timechart span=1h count() by source_type
package query

import (
	"net"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/bhd-cap/logged/internal/schema"
)

// Op is a node type.
type Op int

const (
	OpTrue Op = iota
	OpAnd
	OpOr
	OpNot
	OpCmp
	OpText
)

// Cmp is a comparison operator.
type Cmp int

const (
	CmpEq Cmp = iota
	CmpContains
	CmpStartsWith
	CmpEndsWith
	CmpWildcard
	CmpRegex
	CmpCIDR
	CmpExists
	CmpGt
	CmpGte
	CmpLt
	CmpLte
)

var cmpNames = map[Cmp]string{CmpEq: "eq", CmpContains: "contains", CmpStartsWith: "startswith", CmpEndsWith: "endswith",
	CmpWildcard: "wildcard", CmpRegex: "re", CmpCIDR: "cidr", CmpExists: "exists", CmpGt: "gt", CmpGte: "gte", CmpLt: "lt", CmpLte: "lte"}

func (c Cmp) String() string { return cmpNames[c] }

// Node is a filter expression tree node.
type Node struct {
	Op       Op
	Children []*Node
	Field    string // canonical field name (column or attribute key)
	IsColumn bool
	Cmp      Cmp
	Value    string // comparison / free-text value

	re    *regexp.Regexp
	ipnet *net.IPNet
	num   float64
	isNum bool
}

// True matches everything.
func True() *Node { return &Node{Op: OpTrue} }

// And combines nodes, dropping OpTrue children.
func And(nodes ...*Node) *Node {
	var kids []*Node
	for _, n := range nodes {
		if n == nil || n.Op == OpTrue {
			continue
		}
		if n.Op == OpAnd {
			kids = append(kids, n.Children...)
			continue
		}
		kids = append(kids, n)
	}
	switch len(kids) {
	case 0:
		return True()
	case 1:
		return kids[0]
	}
	return &Node{Op: OpAnd, Children: kids}
}

// Or combines nodes.
func Or(nodes ...*Node) *Node {
	var kids []*Node
	for _, n := range nodes {
		if n == nil {
			continue
		}
		if n.Op == OpTrue {
			return True()
		}
		if n.Op == OpOr {
			kids = append(kids, n.Children...)
			continue
		}
		kids = append(kids, n)
	}
	if len(kids) == 1 {
		return kids[0]
	}
	return &Node{Op: OpOr, Children: kids}
}

// Not negates a node.
func Not(n *Node) *Node {
	if n.Op == OpNot {
		return n.Children[0]
	}
	return &Node{Op: OpNot, Children: []*Node{n}}
}

// NewCmp builds and prepares a comparison node.
func NewCmp(field string, cmp Cmp, value string) (*Node, error) {
	name, isCol := schema.CanonicalField(field)
	n := &Node{Op: OpCmp, Field: name, IsColumn: isCol, Cmp: cmp, Value: value}
	return n, n.prepare()
}

// Text builds a free-text node.
func Text(v string) *Node { return &Node{Op: OpText, Value: v} }

func (n *Node) prepare() error {
	switch n.Cmp {
	case CmpRegex:
		re, err := regexp.Compile(n.Value)
		if err != nil {
			return err
		}
		n.re = re
	case CmpWildcard:
		re, err := regexp.Compile("(?is)^" + globToRegex(n.Value) + "$")
		if err != nil {
			return err
		}
		n.re = re
	case CmpCIDR:
		_, ipn, err := net.ParseCIDR(n.Value)
		if err != nil {
			return err
		}
		n.ipnet = ipn
	case CmpGt, CmpGte, CmpLt, CmpLte, CmpEq:
		if n.Field == "ts" || n.Field == "ingest_ts" {
			if t, ok := ParseTime(n.Value, time.Now()); ok {
				n.num, n.isNum = float64(t.UnixMilli()), true
			}
		} else if f, err := strconv.ParseFloat(n.Value, 64); err == nil {
			n.num, n.isNum = f, true
		}
		if n.Cmp != CmpEq && !n.isNum {
			return &Error{Msg: "numeric comparison needs a number: " + n.Field + " " + n.Value}
		}
	}
	return nil
}

func globToRegex(g string) string {
	var b strings.Builder
	for _, r := range g {
		switch r {
		case '*':
			b.WriteString(".*")
		case '?':
			b.WriteString(".")
		default:
			b.WriteString(regexp.QuoteMeta(string(r)))
		}
	}
	return b.String()
}

// Match evaluates the node against an event (used by the in-memory store and the detection engine).
func (n *Node) Match(e *schema.Event) bool {
	switch n.Op {
	case OpTrue:
		return true
	case OpAnd:
		for _, c := range n.Children {
			if !c.Match(e) {
				return false
			}
		}
		return true
	case OpOr:
		for _, c := range n.Children {
			if c.Match(e) {
				return true
			}
		}
		return false
	case OpNot:
		return !n.Children[0].Match(e)
	case OpText:
		return containsFold(e.Message, n.Value) || containsFold(e.Raw, n.Value) || containsFold(e.Signature, n.Value)
	case OpCmp:
		return n.matchCmp(e)
	}
	return false
}

func (n *Node) matchCmp(e *schema.Event) bool {
	if n.Field == "tags" && n.IsColumn {
		for _, t := range e.Tags {
			if n.matchString(t) {
				return true
			}
		}
		return n.Cmp == CmpExists && len(e.Tags) > 0
	}
	switch n.Cmp {
	case CmpExists:
		v, ok := e.Get(n.Field)
		if !ok {
			return false
		}
		if schema.NumericColumns[n.Field] {
			return v != "0"
		}
		return v != ""
	case CmpGt, CmpGte, CmpLt, CmpLte:
		v, ok := e.GetNum(n.Field)
		if !ok {
			return false
		}
		switch n.Cmp {
		case CmpGt:
			return v > n.num
		case CmpGte:
			return v >= n.num
		case CmpLt:
			return v < n.num
		default:
			return v <= n.num
		}
	case CmpCIDR:
		v, ok := e.Get(n.Field)
		if !ok {
			return false
		}
		ip := net.ParseIP(v)
		return ip != nil && n.ipnet.Contains(ip)
	}
	if n.Cmp == CmpEq && n.isNum && (schema.NumericColumns[n.Field] || n.Field == "ts") {
		v, ok := e.GetNum(n.Field)
		return ok && v == n.num
	}
	v, ok := e.Get(n.Field)
	if !ok {
		return n.Cmp == CmpEq && n.Value == ""
	}
	return n.matchString(v)
}

func (n *Node) matchString(v string) bool {
	switch n.Cmp {
	case CmpEq:
		return strings.EqualFold(v, n.Value)
	case CmpContains:
		return containsFold(v, n.Value)
	case CmpStartsWith:
		return len(v) >= len(n.Value) && strings.EqualFold(v[:len(n.Value)], n.Value)
	case CmpEndsWith:
		return len(v) >= len(n.Value) && strings.EqualFold(v[len(v)-len(n.Value):], n.Value)
	case CmpWildcard, CmpRegex:
		return n.re.MatchString(v)
	case CmpExists:
		return v != ""
	}
	return false
}

func containsFold(s, sub string) bool {
	if sub == "" {
		return true
	}
	if len(s) < len(sub) {
		return false
	}
	return strings.Contains(strings.ToLower(s), strings.ToLower(sub))
}

// Fields returns every field referenced by the expression.
func (n *Node) Fields() []string {
	seen := map[string]bool{}
	var out []string
	var walk func(*Node)
	walk = func(x *Node) {
		if x.Op == OpCmp && !seen[x.Field] {
			seen[x.Field] = true
			out = append(out, x.Field)
		}
		for _, c := range x.Children {
			walk(c)
		}
	}
	walk(n)
	return out
}

// String renders the node back into query syntax (normalized).
func (n *Node) String() string {
	switch n.Op {
	case OpTrue:
		return "*"
	case OpAnd, OpOr:
		sep := " AND "
		if n.Op == OpOr {
			sep = " OR "
		}
		parts := make([]string, len(n.Children))
		for i, c := range n.Children {
			s := c.String()
			if c.Op == OpAnd || c.Op == OpOr {
				s = "(" + s + ")"
			}
			parts[i] = s
		}
		return strings.Join(parts, sep)
	case OpNot:
		return "NOT " + n.Children[0].String()
	case OpText:
		return strconv.Quote(n.Value)
	}
	f := n.Field
	if !n.IsColumn {
		f = "attrs." + f
	}
	switch n.Cmp {
	case CmpEq:
		return f + ":" + quoteIfNeeded(n.Value)
	case CmpWildcard:
		return f + ":" + n.Value
	case CmpContains:
		return f + ":*" + n.Value + "*"
	case CmpStartsWith:
		return f + ":" + n.Value + "*"
	case CmpEndsWith:
		return f + ":*" + n.Value
	case CmpRegex:
		return f + "=~" + strconv.Quote(n.Value)
	case CmpCIDR:
		return f + ":" + n.Value
	case CmpExists:
		return f + ":*"
	case CmpGt:
		return f + ">" + n.Value
	case CmpGte:
		return f + ">=" + n.Value
	case CmpLt:
		return f + "<" + n.Value
	case CmpLte:
		return f + "<=" + n.Value
	}
	return ""
}

func quoteIfNeeded(v string) string {
	if v == "" || strings.ContainsAny(v, " \t()\"|*") {
		return strconv.Quote(v)
	}
	return v
}

// ParseTime accepts RFC3339, dates, unix seconds/ms and relative "now-15m", "-24h", "7d".
func ParseTime(s string, now time.Time) (time.Time, bool) {
	s = strings.TrimSpace(s)
	if s == "" {
		return time.Time{}, false
	}
	if s == "now" {
		return now, true
	}
	rel := strings.TrimPrefix(s, "now")
	if strings.HasPrefix(rel, "-") || strings.HasPrefix(rel, "+") {
		d, err := ParseDuration(rel[1:])
		if err == nil {
			if rel[0] == '-' {
				return now.Add(-d), true
			}
			return now.Add(d), true
		}
	}
	if d, err := ParseDuration(s); err == nil && rel == s && !strings.ContainsAny(s, "-:T") {
		return now.Add(-d), true
	}
	if n, err := strconv.ParseInt(s, 10, 64); err == nil {
		if n > 1e11 {
			return time.UnixMilli(n).UTC(), true
		}
		return time.Unix(n, 0).UTC(), true
	}
	for _, l := range []string{time.RFC3339Nano, "2006-01-02T15:04:05", "2006-01-02 15:04:05", "2006-01-02T15:04", "2006-01-02"} {
		if t, err := time.ParseInLocation(l, s, time.UTC); err == nil {
			return t, true
		}
	}
	return time.Time{}, false
}

// ParseDuration extends time.ParseDuration with d (days) and w (weeks).
func ParseDuration(s string) (time.Duration, error) {
	s = strings.TrimSpace(s)
	if strings.HasSuffix(s, "d") || strings.HasSuffix(s, "w") {
		n, err := strconv.Atoi(s[:len(s)-1])
		if err != nil {
			return 0, err
		}
		if s[len(s)-1] == 'w' {
			n *= 7
		}
		return time.Duration(n) * 24 * time.Hour, nil
	}
	return time.ParseDuration(s)
}

// Error is a query syntax error with position.
type Error struct {
	Pos int
	Msg string
}

func (e *Error) Error() string {
	if e.Pos > 0 {
		return "query: " + e.Msg + " at position " + strconv.Itoa(e.Pos)
	}
	return "query: " + e.Msg
}
