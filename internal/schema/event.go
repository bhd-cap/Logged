// Package schema defines the normalized event model shared by the collector,
// the ingest pipeline, the detection engine and the storage layer.
//
// The model is intentionally flat (one row per event) so it maps 1:1 onto the
// ClickHouse `events` table. It borrows naming from ECS/OCSF but stays small:
// anything vendor-specific that has no first-class column lives in Attrs.
package schema

import (
	"crypto/rand"
	"encoding/hex"
	"net"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Severity levels (1..5). Stored as UInt8.
const (
	SevInfo     uint8 = 1
	SevLow      uint8 = 2
	SevMedium   uint8 = 3
	SevHigh     uint8 = 4
	SevCritical uint8 = 5
)

// SeverityName returns the label for a severity level.
func SeverityName(s uint8) string {
	switch s {
	case SevLow:
		return "low"
	case SevMedium:
		return "medium"
	case SevHigh:
		return "high"
	case SevCritical:
		return "critical"
	default:
		return "info"
	}
}

// ParseSeverity accepts names ("high"), numbers ("4") and common vendor words.
func ParseSeverity(s string) uint8 {
	s = strings.ToLower(strings.TrimSpace(s))
	switch s {
	case "critical", "crit", "emergency", "emerg", "alert", "fatal", "very-high", "very high", "5":
		return SevCritical
	case "high", "error", "err", "severe", "4", "major":
		return SevHigh
	case "medium", "med", "warning", "warn", "moderate", "3", "average", "suspicious":
		return SevMedium
	case "low", "notice", "minor", "2", "malicious-low":
		return SevLow
	case "info", "informational", "information", "debug", "1", "0", "none", "not classified":
		return SevInfo
	}
	return SevInfo
}

// Categories. Kept as plain strings so new ones can be added without migrations.
const (
	CatNetwork        = "network"        // traffic / connections / flows / firewall allow-deny
	CatIDS            = "ids"            // IPS / IDS / threat prevention
	CatAuthentication = "authentication" // logins, MFA, kerberos
	CatIAM            = "iam"            // account and group changes
	CatEndpoint       = "endpoint"       // process, file, registry
	CatDNS            = "dns"
	CatWeb            = "web" // proxy / URL filtering
	CatEmail          = "email"
	CatAlert          = "alert" // detections produced by a third-party security tool (EDR/XDR/MDR)
	CatVPN            = "vpn"
	CatSystem         = "system" // device health, config changes, service events
	CatAudit          = "audit"  // administrative actions
	CatMonitoring     = "monitoring"
	CatVulnerability  = "vulnerability"
	CatCloud          = "cloud"
	CatOther          = "other"
)

// Outcomes.
const (
	OutcomeSuccess = "success"
	OutcomeFailure = "failure"
	OutcomeUnknown = "unknown"
)

// Directions, computed from RFC1918/ULA classification of src/dst.
const (
	DirInbound  = "inbound"
	DirOutbound = "outbound"
	DirInternal = "internal"
	DirExternal = "external"
)

// Event is the normalized record.
type Event struct {
	ID            string            `json:"id"`
	TenantID      string            `json:"tenant_id"`
	Timestamp     time.Time         `json:"ts"`
	IngestTime    time.Time         `json:"ingest_ts"`
	CollectorID   string            `json:"collector_id,omitempty"`
	SourceType    string            `json:"source_type"`
	SourceIP      string            `json:"source_ip,omitempty"` // the device/exporter that sent the log
	Vendor        string            `json:"vendor,omitempty"`
	Product       string            `json:"product,omitempty"`
	Category      string            `json:"category"`
	Action        string            `json:"action,omitempty"`
	Outcome       string            `json:"outcome,omitempty"`
	Severity      uint8             `json:"severity"`
	Message       string            `json:"message,omitempty"`
	SrcIP         string            `json:"src_ip,omitempty"`
	SrcPort       uint16            `json:"src_port,omitempty"`
	DstIP         string            `json:"dst_ip,omitempty"`
	DstPort       uint16            `json:"dst_port,omitempty"`
	Protocol      string            `json:"protocol,omitempty"`
	Application   string            `json:"app,omitempty"`
	Direction     string            `json:"direction,omitempty"`
	BytesIn       uint64            `json:"bytes_in,omitempty"`
	BytesOut      uint64            `json:"bytes_out,omitempty"`
	Packets       uint64            `json:"packets,omitempty"`
	DurationMs    uint64            `json:"duration_ms,omitempty"`
	Host          string            `json:"host,omitempty"` // endpoint / device the event is about
	SrcHost       string            `json:"src_host,omitempty"`
	DstHost       string            `json:"dst_host,omitempty"`
	User          string            `json:"user,omitempty"`
	UserDomain    string            `json:"user_domain,omitempty"`
	TargetUser    string            `json:"target_user,omitempty"`
	Process       string            `json:"process,omitempty"`
	CommandLine   string            `json:"command_line,omitempty"`
	FileHash      string            `json:"file_hash,omitempty"`
	FilePath      string            `json:"file_path,omitempty"`
	URL           string            `json:"url,omitempty"`
	Domain        string            `json:"domain,omitempty"`
	SrcCountry    string            `json:"src_country,omitempty"`
	DstCountry    string            `json:"dst_country,omitempty"`
	RuleName      string            `json:"rule_name,omitempty"` // vendor policy / rule name
	Signature     string            `json:"signature,omitempty"` // threat / IDS signature / detection name
	SignatureID   string            `json:"signature_id,omitempty"`
	Tags          []string          `json:"tags,omitempty"`
	Attrs         map[string]string `json:"attrs,omitempty"`
	Raw           string            `json:"raw,omitempty"`
	RetentionDays uint16            `json:"retention_days,omitempty"`
}

// NewID returns a random 128-bit hex id (UUID-shaped, version 4).
func NewID() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	h := hex.EncodeToString(b[:])
	return h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:32]
}

// SetAttr sets an attribute, allocating the map when needed. Empty values are ignored.
func (e *Event) SetAttr(k, v string) {
	if v == "" || k == "" {
		return
	}
	if e.Attrs == nil {
		e.Attrs = make(map[string]string, 8)
	}
	e.Attrs[k] = v
}

// AddTag appends a tag if not present.
func (e *Event) AddTag(t string) {
	for _, x := range e.Tags {
		if x == t {
			return
		}
	}
	e.Tags = append(e.Tags, t)
}

// HasTag reports whether the tag is present.
func (e *Event) HasTag(t string) bool {
	for _, x := range e.Tags {
		if x == t {
			return true
		}
	}
	return false
}

// Columns is the list of first-class fields usable in queries and rules,
// in the order they are stored. Kept in sync with Get and the ClickHouse DDL.
var Columns = []string{
	"id", "tenant_id", "ts", "ingest_ts", "collector_id", "source_type", "source_ip", "vendor", "product",
	"category", "action", "outcome", "severity", "message", "src_ip", "src_port", "dst_ip", "dst_port",
	"protocol", "app", "direction", "bytes_in", "bytes_out", "packets", "duration_ms", "host", "src_host",
	"dst_host", "user", "user_domain", "target_user", "process", "command_line", "file_hash", "file_path",
	"url", "domain", "src_country", "dst_country", "rule_name", "signature", "signature_id", "tags", "raw",
}

// NumericColumns are columns compared numerically.
var NumericColumns = map[string]bool{
	"severity": true, "src_port": true, "dst_port": true, "bytes_in": true, "bytes_out": true,
	"packets": true, "duration_ms": true,
}

// IPColumns are columns that hold IP addresses (support CIDR matching).
var IPColumns = map[string]bool{"src_ip": true, "dst_ip": true, "source_ip": true}

// TimeColumns hold timestamps.
var TimeColumns = map[string]bool{"ts": true, "ingest_ts": true}

var columnSet = func() map[string]bool {
	m := make(map[string]bool, len(Columns))
	for _, c := range Columns {
		m[c] = true
	}
	return m
}()

// fieldAliases lets analysts use common names from other products.
var fieldAliases = map[string]string{
	"src": "src_ip", "source.ip": "src_ip", "srcip": "src_ip", "client_ip": "src_ip",
	"dst": "dst_ip", "destination.ip": "dst_ip", "dstip": "dst_ip",
	"sport": "src_port", "dport": "dst_port", "srcport": "src_port", "dstport": "dst_port",
	"source.port": "src_port", "destination.port": "dst_port",
	"username": "user", "user.name": "user", "account": "user",
	"hostname": "host", "host.name": "host", "computer": "host", "device": "host",
	"proto": "protocol", "sev": "severity", "msg": "message", "type": "source_type", "sourcetype": "source_type",
	"query": "domain", "dns.question.name": "domain", "hash": "file_hash", "sha256": "file_hash",
	"application": "app", "timestamp": "ts", "@timestamp": "ts", "event.category": "category",
	"event.action": "action", "event.outcome": "outcome", "rule": "rule_name", "threat": "signature",
}

// CanonicalField resolves aliases and reports whether the field is a first-class column.
// Unknown fields are treated as attribute keys (attrs['name']).
func CanonicalField(f string) (name string, isColumn bool) {
	f = strings.TrimSpace(f)
	lf := strings.ToLower(f)
	if a, ok := fieldAliases[lf]; ok {
		return a, true
	}
	if columnSet[lf] {
		return lf, true
	}
	if strings.HasPrefix(lf, "attrs.") {
		return f[len("attrs."):], false
	}
	return f, false
}

// Get returns the string value of a field (column or attribute).
func (e *Event) Get(field string) (string, bool) {
	name, isCol := CanonicalField(field)
	if !isCol {
		v, ok := e.Attrs[name]
		return v, ok
	}
	switch name {
	case "id":
		return e.ID, e.ID != ""
	case "tenant_id":
		return e.TenantID, e.TenantID != ""
	case "ts":
		return e.Timestamp.UTC().Format(time.RFC3339Nano), !e.Timestamp.IsZero()
	case "ingest_ts":
		return e.IngestTime.UTC().Format(time.RFC3339Nano), !e.IngestTime.IsZero()
	case "collector_id":
		return e.CollectorID, e.CollectorID != ""
	case "source_type":
		return e.SourceType, e.SourceType != ""
	case "source_ip":
		return e.SourceIP, e.SourceIP != ""
	case "vendor":
		return e.Vendor, e.Vendor != ""
	case "product":
		return e.Product, e.Product != ""
	case "category":
		return e.Category, e.Category != ""
	case "action":
		return e.Action, e.Action != ""
	case "outcome":
		return e.Outcome, e.Outcome != ""
	case "severity":
		return strconv.Itoa(int(e.Severity)), true
	case "message":
		return e.Message, e.Message != ""
	case "src_ip":
		return e.SrcIP, e.SrcIP != ""
	case "src_port":
		return strconv.Itoa(int(e.SrcPort)), e.SrcPort != 0
	case "dst_ip":
		return e.DstIP, e.DstIP != ""
	case "dst_port":
		return strconv.Itoa(int(e.DstPort)), e.DstPort != 0
	case "protocol":
		return e.Protocol, e.Protocol != ""
	case "app":
		return e.Application, e.Application != ""
	case "direction":
		return e.Direction, e.Direction != ""
	case "bytes_in":
		return strconv.FormatUint(e.BytesIn, 10), true
	case "bytes_out":
		return strconv.FormatUint(e.BytesOut, 10), true
	case "packets":
		return strconv.FormatUint(e.Packets, 10), true
	case "duration_ms":
		return strconv.FormatUint(e.DurationMs, 10), true
	case "host":
		return e.Host, e.Host != ""
	case "src_host":
		return e.SrcHost, e.SrcHost != ""
	case "dst_host":
		return e.DstHost, e.DstHost != ""
	case "user":
		return e.User, e.User != ""
	case "user_domain":
		return e.UserDomain, e.UserDomain != ""
	case "target_user":
		return e.TargetUser, e.TargetUser != ""
	case "process":
		return e.Process, e.Process != ""
	case "command_line":
		return e.CommandLine, e.CommandLine != ""
	case "file_hash":
		return e.FileHash, e.FileHash != ""
	case "file_path":
		return e.FilePath, e.FilePath != ""
	case "url":
		return e.URL, e.URL != ""
	case "domain":
		return e.Domain, e.Domain != ""
	case "src_country":
		return e.SrcCountry, e.SrcCountry != ""
	case "dst_country":
		return e.DstCountry, e.DstCountry != ""
	case "rule_name":
		return e.RuleName, e.RuleName != ""
	case "signature":
		return e.Signature, e.Signature != ""
	case "signature_id":
		return e.SignatureID, e.SignatureID != ""
	case "tags":
		return strings.Join(e.Tags, ","), len(e.Tags) > 0
	case "raw":
		return e.Raw, e.Raw != ""
	}
	return "", false
}

// GetNum returns a numeric field value.
func (e *Event) GetNum(field string) (float64, bool) {
	name, isCol := CanonicalField(field)
	if isCol {
		switch name {
		case "severity":
			return float64(e.Severity), true
		case "src_port":
			return float64(e.SrcPort), true
		case "dst_port":
			return float64(e.DstPort), true
		case "bytes_in":
			return float64(e.BytesIn), true
		case "bytes_out":
			return float64(e.BytesOut), true
		case "packets":
			return float64(e.Packets), true
		case "duration_ms":
			return float64(e.DurationMs), true
		case "ts":
			return float64(e.Timestamp.UnixMilli()), true
		}
	}
	s, ok := e.Get(field)
	if !ok {
		return 0, false
	}
	f, err := strconv.ParseFloat(s, 64)
	return f, err == nil
}

// Entities returns the entity values (user, host, ip) the event refers to.
// Used by correlation to link alerts into incidents.
func (e *Event) Entities() map[string][]string {
	out := map[string][]string{}
	add := func(kind, v string) {
		v = strings.TrimSpace(v)
		if v == "" || v == "-" || v == "unknown" || v == "N/A" {
			return
		}
		lv := strings.ToLower(v)
		for _, x := range out[kind] {
			if x == lv {
				return
			}
		}
		out[kind] = append(out[kind], lv)
	}
	add("user", NormalizeUser(e.User))
	add("user", NormalizeUser(e.TargetUser))
	// For traffic reported by an observer (firewall, sensor, DNS server), Host is
	// the reporting device, not the subject — the endpoints are src/dst.
	observer := (e.SrcIP != "" || e.DstIP != "") && (e.Category == CatNetwork || e.Category == CatIDS ||
		e.Category == CatWeb || e.Category == CatDNS || e.Category == CatVPN)
	if !observer {
		add("host", NormalizeHost(e.Host))
	}
	add("host", NormalizeHost(e.SrcHost))
	add("host", NormalizeHost(e.DstHost))
	add("ip", e.SrcIP)
	// The public destination of inbound traffic is the organization's own edge
	// address (NAT/VIP). It appears in every inbound event, so using it to link
	// alerts would glue unrelated attacks together.
	if !(e.Direction == DirInbound && !IsPrivateIP(e.DstIP)) {
		add("ip", e.DstIP)
	}
	add("hash", e.FileHash)
	add("domain", e.Domain)
	return out
}

// NormalizeUser strips domain prefixes/suffixes so DOMAIN\jdoe, jdoe@corp.com and jdoe match.
func NormalizeUser(u string) string {
	u = strings.TrimSpace(strings.ToLower(u))
	if i := strings.LastIndex(u, `\`); i >= 0 {
		u = u[i+1:]
	}
	if i := strings.Index(u, "@"); i > 0 {
		u = u[:i]
	}
	return u
}

// NormalizeHost lower-cases and strips the DNS suffix.
func NormalizeHost(h string) string {
	h = strings.TrimSpace(strings.ToLower(h))
	if net.ParseIP(h) != nil {
		return h
	}
	if i := strings.Index(h, "."); i > 0 {
		h = h[:i]
	}
	return h
}

// IsPrivateIP reports RFC1918, loopback, link-local, CGNAT and ULA addresses.
func IsPrivateIP(s string) bool {
	ip := net.ParseIP(s)
	if ip == nil {
		return false
	}
	if ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified() {
		return true
	}
	if v4 := ip.To4(); v4 != nil && v4[0] == 100 && v4[1]&0xc0 == 64 { // 100.64.0.0/10
		return true
	}
	return false
}

// ComputeDirection fills Direction from src/dst classification.
func (e *Event) ComputeDirection() { e.ComputeDirectionWith(IsPrivateIP) }

// ComputeDirectionWith classifies with a custom "inside" test (private ranges
// plus the tenant's owned public networks).
func (e *Event) ComputeDirectionWith(inside func(string) bool) {
	if e.Direction != "" || e.SrcIP == "" || e.DstIP == "" {
		return
	}
	sp, dp := inside(e.SrcIP), inside(e.DstIP)
	switch {
	case sp && dp:
		e.Direction = DirInternal
	case sp && !dp:
		e.Direction = DirOutbound
	case !sp && dp:
		e.Direction = DirInbound
	default:
		e.Direction = DirExternal
	}
}

// AttrKeys returns sorted attribute keys (stable output for UIs and tests).
func (e *Event) AttrKeys() []string {
	keys := make([]string, 0, len(e.Attrs))
	for k := range e.Attrs {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// RawEvent is what a collector ships to the cloud: the unparsed line plus context.
type RawEvent struct {
	ReceivedAt time.Time         `json:"received_at"`
	SourceIP   string            `json:"source_ip,omitempty"`
	Input      string            `json:"input,omitempty"`       // syslog-udp, syslog-tcp, netflow, http, file
	SourceType string            `json:"source_type,omitempty"` // hint, "" = auto-detect
	Format     string            `json:"format,omitempty"`      // "" (text), "json", "flow"
	Raw        string            `json:"raw"`
	Tags       []string          `json:"tags,omitempty"`
	Fields     map[string]string `json:"fields,omitempty"` // static fields from collector config (site, zone...)
}
