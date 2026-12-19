package parse

import (
	"encoding/json"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/bhd-cap/logged/internal/schema"
)

// Version is bumped whenever normalization output changes, so stored events
// can be re-parsed from raw if needed.
const Version = 1

// Parser normalizes raw events. It is safe for concurrent use.
type Parser struct {
	// Location is used for syslog timestamps that carry no zone (RFC3164).
	Location *time.Location
	// MaxSkew: timestamps further than this from receive time are replaced
	// with the receive time (keeps bad device clocks from hiding events).
	MaxSkew time.Duration
	// KeepRaw stores the original line in Event.Raw (default true via New).
	KeepRaw bool
}

// New returns a Parser with sensible defaults.
func New() *Parser {
	return &Parser{Location: time.UTC, MaxSkew: 7 * 24 * time.Hour, KeepRaw: true}
}

// Parse normalizes one raw event. It never returns an error: anything it can't
// understand becomes a generic event with the line in Message.
func (p *Parser) Parse(r schema.RawEvent) schema.Event {
	now := r.ReceivedAt
	if now.IsZero() {
		now = time.Now().UTC()
	}
	e := schema.Event{
		ID:         schema.NewID(),
		IngestTime: time.Now().UTC(),
		SourceIP:   r.SourceIP,
		SourceType: r.SourceType,
		Category:   schema.CatOther,
		Severity:   schema.SevInfo,
	}
	raw := strings.TrimSpace(r.Raw)
	if p.KeepRaw {
		e.Raw = raw
	}

	switch {
	case r.Format == "flow":
		parseFlowJSON(&e, raw)
	case r.Format == "json" || (len(raw) > 1 && raw[0] == '{'):
		p.parseJSON(&e, raw, r.SourceType)
	default:
		p.parseText(&e, raw, r.SourceType, now)
	}

	for _, t := range r.Tags {
		e.AddTag(t)
	}
	for k, v := range r.Fields {
		e.SetAttr(k, v)
	}
	p.finish(&e, now)
	return e
}

func (p *Parser) finish(e *schema.Event, now time.Time) {
	if e.Timestamp.IsZero() {
		e.Timestamp = now
	} else if p.MaxSkew > 0 {
		d := e.Timestamp.Sub(now)
		if d > p.MaxSkew || d < -p.MaxSkew {
			e.SetAttr("original_ts", e.Timestamp.UTC().Format(time.RFC3339))
			e.Timestamp = now
			e.AddTag("clock_skew")
		}
	}
	e.Timestamp = e.Timestamp.UTC()
	if e.SourceType == "" {
		e.SourceType = "syslog"
	}
	if e.Category == "" {
		e.Category = schema.CatOther
	}
	if e.Outcome == "" {
		e.Outcome = schema.OutcomeUnknown
	}
	if e.Severity == 0 {
		e.Severity = schema.SevInfo
	}
	e.Protocol = normProto(e.Protocol)
	e.SrcIP = cleanIP(e.SrcIP)
	e.DstIP = cleanIP(e.DstIP)
	e.SrcCountry = NormalizeCountry(e.SrcCountry)
	e.DstCountry = NormalizeCountry(e.DstCountry)
	e.ComputeDirection()
	if e.Message == "" && e.Signature != "" {
		e.Message = e.Signature
	}
	if len(e.Message) > 8192 {
		e.Message = e.Message[:8192]
	}
}

func (p *Parser) parseText(e *schema.Event, raw, hint string, now time.Time) {
	sl := ParseSyslog(raw, now, p.Location)
	if sl.HasTime {
		e.Timestamp = sl.Time
	}
	if sl.HasPRI {
		e.Severity = SyslogSeverityToLevel(sl.Severity)
		e.SetAttr("syslog_facility", strconv.Itoa(sl.Facility))
	}
	e.Host = sl.Hostname
	if sl.AppName != "" {
		e.SetAttr("app_name", sl.AppName)
	}
	msg := sl.Message
	e.Message = msg

	if hint != "" {
		if fn, ok := vendorByHint[hint]; ok && fn(p, e, sl, raw) {
			return
		}
	}
	// Order matters: most specific detectors first.
	switch {
	case strings.Contains(raw, "CEF:"):
		if c, ok := ParseCEF(raw); ok {
			applyCEF(e, c)
			return
		}
	case strings.Contains(raw, "LEEF:"):
		if l, ok := ParseLEEF(raw); ok {
			applyLEEF(e, l)
			return
		}
	}
	if isCheckPointSyslog(sl) {
		applyCheckPoint(e, ParseCheckPointKV(firstNonEmpty(sl.SD, msg)))
		return
	}
	if strings.Contains(msg, "%ASA-") || strings.Contains(msg, "%FTD-") || strings.Contains(msg, "%PIX-") {
		applyCiscoASA(e, msg)
		return
	}
	if strings.Contains(msg, "devname=") && (strings.Contains(msg, "logid=") || strings.Contains(msg, "type=")) {
		applyFortinet(e, ParseKV(msg))
		return
	}
	if strings.Contains(msg, "id=firewall") && strings.Contains(msg, "sn=") {
		applySonicWall(e, ParseKV(msg))
		return
	}
	if isPaloAltoCSV(msg) {
		applyPaloAlto(e, msg)
		return
	}
	if sl.AppName == "filterlog" {
		applyPfSense(e, msg)
		return
	}
	if isMeraki(sl) {
		applyMeraki(e, sl)
		return
	}
	switch sl.AppName {
	case "sshd", "sudo", "su", "useradd", "userdel", "usermod", "groupadd", "passwd", "login", "systemd-logind", "gdm-password", "CRON", "cron", "pam":
		applyLinux(e, sl.AppName, msg)
		return
	case "named", "dnsmasq", "pihole-FTL", "unbound":
		if applyDNSText(e, sl.AppName, msg) {
			return
		}
	}
	if strings.HasPrefix(strings.TrimSpace(msg), "{") {
		p.parseJSON(e, strings.TrimSpace(msg), hint)
		return
	}
	// Generic: harvest key=value pairs when present.
	if strings.Count(msg, "=") >= 3 {
		kv := ParseKV(msg)
		if len(kv) >= 3 {
			applyGenericKV(e, kv)
		}
	}
	if e.SourceType == "" {
		e.SourceType = "syslog"
	}
	e.Category = firstNonEmpty(e.Category, schema.CatSystem)
	if e.Category == schema.CatOther {
		e.Category = schema.CatSystem
	}
}

// vendorByHint lets a collector input force a parser (`source_type: fortinet`).
var vendorByHint = map[string]func(*Parser, *schema.Event, Syslog, string) bool{
	"fortinet": func(_ *Parser, e *schema.Event, sl Syslog, _ string) bool {
		applyFortinet(e, ParseKV(sl.Message))
		return true
	},
	"sonicwall": func(_ *Parser, e *schema.Event, sl Syslog, _ string) bool {
		applySonicWall(e, ParseKV(sl.Message))
		return true
	},
	"checkpoint": func(_ *Parser, e *schema.Event, sl Syslog, raw string) bool {
		if c, ok := ParseCEF(raw); ok {
			applyCEF(e, c)
			return true
		}
		if l, ok := ParseLEEF(raw); ok {
			applyLEEF(e, l)
			return true
		}
		applyCheckPoint(e, ParseCheckPointKV(firstNonEmpty(sl.SD, sl.Message)))
		return true
	},
	"cisco_asa": func(_ *Parser, e *schema.Event, sl Syslog, _ string) bool {
		applyCiscoASA(e, sl.Message)
		return true
	},
	"paloalto": func(_ *Parser, e *schema.Event, sl Syslog, _ string) bool {
		if !isPaloAltoCSV(sl.Message) {
			return false
		}
		applyPaloAlto(e, sl.Message)
		return true
	},
	"pfsense": func(_ *Parser, e *schema.Event, sl Syslog, _ string) bool {
		if sl.AppName != "filterlog" {
			return false
		}
		applyPfSense(e, sl.Message)
		return true
	},
	"meraki": func(_ *Parser, e *schema.Event, sl Syslog, _ string) bool {
		applyMeraki(e, sl)
		return true
	},
}

// ---------------------------------------------------------------------------
// JSON

func (p *Parser) parseJSON(e *schema.Event, raw, hint string) {
	var obj map[string]any
	dec := json.NewDecoder(strings.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&obj); err != nil {
		e.Message = raw
		e.Category = schema.CatOther
		e.AddTag("parse_error")
		return
	}
	f := Flatten(obj)
	switch {
	case hint == "zeek" || isZeek(f):
		applyZeek(e, f)
	case hint == "suricata" || f["event_type"] != "" && (f["src_ip"] != "" || f["flow_id"] != ""):
		applySuricata(e, f)
	case hint == "windows" || isWindows(f):
		applyWindows(e, f)
	default:
		applyGenericJSON(e, f)
		if hint != "" {
			e.SourceType = hint
		}
	}
}

// Flatten converts nested JSON into dotted keys with string values.
// Arrays of scalars are joined with ","; arrays of objects are indexed (a.0.b).
func Flatten(obj map[string]any) map[string]string {
	out := make(map[string]string, len(obj)*2)
	var walk func(prefix string, v any)
	walk = func(prefix string, v any) {
		switch t := v.(type) {
		case map[string]any:
			for k, vv := range t {
				key := k
				if prefix != "" {
					key = prefix + "." + k
				}
				walk(key, vv)
			}
		case []any:
			scalars := make([]string, 0, len(t))
			for i, vv := range t {
				switch vv.(type) {
				case map[string]any, []any:
					walk(prefix+"."+strconv.Itoa(i), vv)
				default:
					scalars = append(scalars, scalarString(vv))
				}
			}
			if len(scalars) > 0 {
				out[prefix] = strings.Join(scalars, ",")
			}
		default:
			if prefix != "" {
				out[prefix] = scalarString(v)
			}
		}
	}
	walk("", obj)
	return out
}

func scalarString(v any) string {
	switch t := v.(type) {
	case nil:
		return ""
	case string:
		return t
	case json.Number:
		return t.String()
	case bool:
		if t {
			return "true"
		}
		return "false"
	case float64:
		return strconv.FormatFloat(t, 'f', -1, 64)
	default:
		b, _ := json.Marshal(t)
		return string(b)
	}
}

// pick returns the first non-empty value among keys.
func pick(f map[string]string, keys ...string) string {
	for _, k := range keys {
		if v := f[k]; v != "" && v != "-" && v != "null" {
			return v
		}
	}
	return ""
}

// ---------------------------------------------------------------------------
// helpers shared by vendor normalizers

func atou16(s string) uint16 {
	s = strings.TrimSpace(s)
	if s == "" {
		return 0
	}
	n, err := strconv.ParseUint(s, 10, 16)
	if err != nil {
		if f, err := strconv.ParseFloat(s, 64); err == nil && f >= 0 && f < 65536 {
			return uint16(f)
		}
		return 0
	}
	return uint16(n)
}

func atou64(s string) uint64 {
	s = strings.TrimSpace(s)
	if s == "" {
		return 0
	}
	n, err := strconv.ParseUint(s, 10, 64)
	if err != nil {
		if f, err := strconv.ParseFloat(s, 64); err == nil && f >= 0 {
			return uint64(f)
		}
		return 0
	}
	return n
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}

func cleanIP(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	s = strings.Trim(s, "[]")
	if ip := net.ParseIP(s); ip != nil {
		if v4 := ip.To4(); v4 != nil {
			return v4.String()
		}
		return ip.String()
	}
	// "1.2.3.4%eth0" / "fe80::1%2"
	if i := strings.IndexByte(s, '%'); i > 0 {
		return cleanIP(s[:i])
	}
	return ""
}

var protoNumbers = map[string]string{"1": "icmp", "6": "tcp", "17": "udp", "47": "gre", "50": "esp", "51": "ah", "58": "icmpv6", "132": "sctp"}

func normProto(p string) string {
	p = strings.ToLower(strings.TrimSpace(p))
	if n, ok := protoNumbers[p]; ok {
		return n
	}
	if i := strings.IndexByte(p, '/'); i > 0 { // sonicwall "tcp/https"
		p = p[:i]
	}
	return p
}

// normAction maps vendor verbs onto allow / deny / alert (others are kept lower-cased).
func normAction(a string) string {
	a = strings.ToLower(strings.TrimSpace(a))
	switch a {
	case "accept", "accepted", "allow", "allowed", "permit", "permitted", "pass", "passed", "built", "ok",
		"close", "timeout", "server-rst", "client-rst", "forward", "est-allowed", "passthrough", "teardown", "start", "end":
		return "allow"
	case "deny", "denied", "drop", "dropped", "reject", "rejected", "block", "blocked", "prevent", "prevented",
		"reset-both", "reset-client", "reset-server", "drop-icmp", "drop-all-packets", "quarantine", "quarantined", "deny-all", "sinkhole":
		return "deny"
	case "detect", "detected", "alert", "alerted", "monitor", "log", "inline", "bypass":
		return "alert"
	}
	return a
}

// splitIPPort splits "1.2.3.4:443", "1.2.3.4/443", "[::1]:443" and SonicWall "1.2.3.4:443:X1".
func splitIPPort(s string) (string, uint16) {
	s = strings.TrimSpace(s)
	if s == "" {
		return "", 0
	}
	if strings.HasPrefix(s, "[") {
		if h, p, err := net.SplitHostPort(s); err == nil {
			return h, atou16(p)
		}
	}
	if strings.Count(s, ":") >= 2 && net.ParseIP(s) == nil {
		parts := strings.Split(s, ":")
		if net.ParseIP(parts[0]) != nil { // sonicwall ip:port:iface
			return parts[0], atou16(parts[1])
		}
	}
	for _, sep := range []string{"/", ":"} {
		if i := strings.LastIndex(s, sep); i > 0 && net.ParseIP(s[:i]) != nil {
			return s[:i], atou16(s[i+1:])
		}
	}
	return s, 0
}

func parseEpochOrTime(s string) (time.Time, bool) {
	s = strings.TrimSpace(s)
	if s == "" {
		return time.Time{}, false
	}
	if f, err := strconv.ParseFloat(s, 64); err == nil {
		switch {
		case f > 1e17: // ns
			return time.Unix(0, int64(f)), true
		case f > 1e14: // us
			return time.UnixMicro(int64(f)), true
		case f > 1e11: // ms
			return time.UnixMilli(int64(f)), true
		case f > 1e8:
			sec := int64(f)
			return time.Unix(sec, int64((f-float64(sec))*1e9)), true
		}
		return time.Time{}, false
	}
	for _, layout := range []string{time.RFC3339Nano, "2006-01-02T15:04:05.999999999Z0700", "2006-01-02 15:04:05.999999999", "2006-01-02T15:04:05", "2006-01-02 15:04:05", "2006/01/02 15:04:05", "Jan 02 2006 15:04:05", "02Jan2006 15:04:05"} {
		if t, err := time.Parse(layout, s); err == nil {
			return t, true
		}
	}
	return time.Time{}, false
}
