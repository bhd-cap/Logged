package query

import (
	"net"
	"strconv"
	"strings"

	"github.com/bhd-cap/logged/internal/schema"
)

func schemaCanonical(f string) (string, bool) { return schema.CanonicalField(f) }

func parseCIDRLoose(v string) (*net.IPNet, error) {
	_, n, err := net.ParseCIDR(v)
	return n, err
}

// SQL compiles filter trees into ClickHouse SQL using server-side query
// parameters ({pN:Type}); values are never interpolated into SQL text.
type SQL struct {
	Params map[string]string
	n      int
}

// NewSQL returns an empty builder.
func NewSQL() *SQL { return &SQL{Params: map[string]string{}} }

// Param registers a parameter and returns its placeholder.
func (b *SQL) Param(typ, val string) string {
	b.n++
	name := "p" + strconv.Itoa(b.n)
	b.Params[name] = val
	return "{" + name + ":" + typ + "}"
}

// FieldExpr returns the SQL expression for a field (column or attrs map lookup).
func (b *SQL) FieldExpr(field string) string {
	name, isCol := schema.CanonicalField(field)
	if !isCol {
		return "attrs[" + b.Param("String", name) + "]"
	}
	switch name {
	case "app":
		return "`app`"
	}
	return "`" + name + "`"
}

// Where renders a filter node. OpTrue renders as "1".
func (b *SQL) Where(n *Node) string {
	switch n.Op {
	case OpTrue:
		return "1"
	case OpAnd, OpOr:
		sep := " AND "
		if n.Op == OpOr {
			sep = " OR "
		}
		parts := make([]string, len(n.Children))
		for i, c := range n.Children {
			parts[i] = "(" + b.Where(c) + ")"
		}
		return strings.Join(parts, sep)
	case OpNot:
		return "NOT (" + b.Where(n.Children[0]) + ")"
	case OpText:
		p := b.Param("String", n.Value)
		return "(positionCaseInsensitive(message, " + p + ") > 0 OR positionCaseInsensitive(raw, " + p + ") > 0 OR positionCaseInsensitive(signature, " + p + ") > 0)"
	case OpCmp:
		return b.cmp(n)
	}
	return "0"
}

func (b *SQL) cmp(n *Node) string {
	isCol := n.IsColumn
	field := n.Field
	if isCol && field == "tags" {
		return b.tagsCmp(n)
	}
	col := b.FieldExpr(field)
	if !isCol {
		col = b.FieldExpr("attrs." + field)
	}
	numeric := isCol && schema.NumericColumns[field]
	isTime := isCol && schema.TimeColumns[field]
	isIP := isCol && schema.IPColumns[field]

	switch n.Cmp {
	case CmpExists:
		switch {
		case !isCol:
			return "mapContains(attrs, " + b.Param("String", field) + ")"
		case numeric:
			return col + " != 0"
		case isTime:
			return "1"
		}
		return col + " != ''"
	case CmpGt, CmpGte, CmpLt, CmpLte:
		op := map[Cmp]string{CmpGt: ">", CmpGte: ">=", CmpLt: "<", CmpLte: "<="}[n.Cmp]
		switch {
		case isTime:
			return "toUnixTimestamp64Milli(" + col + ") " + op + " " + b.Param("Int64", strconv.FormatInt(int64(n.num), 10))
		case numeric:
			return col + " " + op + " " + b.Param("Float64", formatFloat(n.num))
		}
		return "toFloat64OrNull(" + col + ") " + op + " " + b.Param("Float64", formatFloat(n.num))
	case CmpCIDR:
		p := b.Param("String", n.Value)
		// isIPAddressInRange throws on non-IP input: guard with isIPv4String/isIPv6String.
		return "((isIPv4String(" + col + ") OR isIPv6String(" + col + ")) AND isIPAddressInRange(" + col + ", " + p + "))"
	case CmpRegex:
		return "match(" + col + ", " + b.Param("String", n.Value) + ")"
	case CmpContains:
		return "positionCaseInsensitive(" + col + ", " + b.Param("String", n.Value) + ") > 0"
	case CmpStartsWith:
		return "startsWith(lower(" + col + "), " + b.Param("String", strings.ToLower(n.Value)) + ")"
	case CmpEndsWith:
		return "endsWith(lower(" + col + "), " + b.Param("String", strings.ToLower(n.Value)) + ")"
	case CmpWildcard:
		return "lower(" + col + ") LIKE " + b.Param("String", globToLike(strings.ToLower(n.Value)))
	}
	// CmpEq
	switch {
	case numeric && n.isNum:
		return col + " = " + b.Param("Float64", formatFloat(n.num))
	case numeric:
		return "0"
	case isTime && n.isNum:
		return "toUnixTimestamp64Milli(" + col + ") = " + b.Param("Int64", strconv.FormatInt(int64(n.num), 10))
	case isIP:
		return col + " = " + b.Param("String", strings.ToLower(n.Value))
	case n.Value == "" && !isCol:
		return "NOT mapContains(attrs, " + b.Param("String", field) + ")"
	}
	return "lower(" + col + ") = " + b.Param("String", strings.ToLower(n.Value))
}

func (b *SQL) tagsCmp(n *Node) string {
	switch n.Cmp {
	case CmpExists:
		return "notEmpty(tags)"
	case CmpEq:
		return "has(arrayMap(x -> lower(x), tags), " + b.Param("String", strings.ToLower(n.Value)) + ")"
	case CmpContains:
		return "arrayExists(x -> positionCaseInsensitive(x, " + b.Param("String", n.Value) + ") > 0, tags)"
	case CmpStartsWith:
		return "arrayExists(x -> startsWith(lower(x), " + b.Param("String", strings.ToLower(n.Value)) + "), tags)"
	case CmpEndsWith:
		return "arrayExists(x -> endsWith(lower(x), " + b.Param("String", strings.ToLower(n.Value)) + "), tags)"
	case CmpWildcard:
		return "arrayExists(x -> lower(x) LIKE " + b.Param("String", globToLike(strings.ToLower(n.Value))) + ", tags)"
	case CmpRegex:
		return "arrayExists(x -> match(x, " + b.Param("String", n.Value) + "), tags)"
	}
	return "0"
}

func globToLike(g string) string {
	var sb strings.Builder
	for _, r := range g {
		switch r {
		case '*':
			sb.WriteByte('%')
		case '?':
			sb.WriteByte('_')
		case '%', '_', '\\':
			sb.WriteByte('\\')
			sb.WriteRune(r)
		default:
			sb.WriteRune(r)
		}
	}
	return sb.String()
}

func formatFloat(f float64) string { return strconv.FormatFloat(f, 'f', -1, 64) }

// AggExpr renders an aggregation as SQL.
func (b *SQL) AggExpr(a Agg) string {
	switch a.Func {
	case "count":
		return "count()"
	case "dc":
		return "uniq(" + b.FieldExpr(a.Field) + ")"
	}
	col := b.FieldExpr(a.Field)
	if name, isCol := schema.CanonicalField(a.Field); isCol && schema.TimeColumns[name] {
		return a.Func + "(toUnixTimestamp64Milli(" + col + "))"
	}
	if name, isCol := schema.CanonicalField(a.Field); !isCol || !schema.NumericColumns[name] {
		col = "toFloat64OrZero(toString(" + col + "))"
	}
	return a.Func + "(" + col + ")"
}
