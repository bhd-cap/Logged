// Package scanner is Logged's network vulnerability scanner. It runs inside the
// on-site collector: TCP discovery and port scanning of configured targets,
// service identification from banners, HTTP and TLS, a set of read-only
// misconfiguration checks, and (optionally) Nuclei. Results go to the cloud,
// which matches product versions to CVEs and tracks findings over time.
//
// Every check is non-destructive: connect, read what the service volunteers,
// send one read-only request where a protocol needs it. No exploitation, no
// password guessing (the only "credentials" tried are the published defaults
// for read-only SNMP and anonymous FTP).
package scanner

import (
	"errors"
	"fmt"
	"math/big"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Settings is a collector's scan configuration (set centrally by the MSSP).
type Settings struct {
	Enabled bool     `json:"enabled" yaml:"enabled"`
	Targets []string `json:"targets" yaml:"targets"`                     // IP, CIDR, or a-b range ("10.0.0.10-10.0.0.50")
	Exclude []string `json:"exclude,omitempty" yaml:"exclude,omitempty"` // same forms
	// Ports: "common" (default, ~100 ports), "extended" (~300), or a list such as "22,80,443,8000-8100".
	Ports    string `json:"ports,omitempty" yaml:"ports,omitempty"`
	Interval string `json:"interval,omitempty" yaml:"interval,omitempty"` // default 24h, minimum 1h
	// Window limits scheduled scans to a local-time window, e.g. "01:00-05:00" (may wrap midnight).
	// "Scan now" ignores it.
	Window      string `json:"window,omitempty" yaml:"window,omitempty"`
	Rate        int    `json:"rate,omitempty" yaml:"rate,omitempty"`               // connection attempts per second (default 100)
	Concurrency int    `json:"concurrency,omitempty" yaml:"concurrency,omitempty"` // parallel connections (default 64)
	TimeoutMS   int    `json:"timeout_ms,omitempty" yaml:"timeout_ms,omitempty"`   // per connection (default 1500)
	MaxHosts    int    `json:"max_hosts,omitempty" yaml:"max_hosts,omitempty"`     // refuse larger target sets (default 4096)
	// AllowPublic permits non-private targets (a client's own internet edge).
	// Off by default so a typo can never point the scanner at the internet.
	AllowPublic bool          `json:"allow_public,omitempty" yaml:"allow_public,omitempty"`
	SkipUDP     bool          `json:"skip_udp,omitempty" yaml:"skip_udp,omitempty"` // no SNMP probe
	Nuclei      *NucleiConfig `json:"nuclei,omitempty" yaml:"nuclei,omitempty"`
}

// NucleiConfig runs ProjectDiscovery Nuclei against discovered web services when
// the binary is installed on the collector host.
type NucleiConfig struct {
	Enabled  bool   `json:"enabled" yaml:"enabled"`
	Path     string `json:"path,omitempty" yaml:"path,omitempty"`         // default: "nuclei" on PATH
	Severity string `json:"severity,omitempty" yaml:"severity,omitempty"` // default "medium,high,critical"
}

const (
	DefaultRate        = 100
	DefaultConcurrency = 64
	DefaultTimeout     = 1500 * time.Millisecond
	DefaultMaxHosts    = 4096
	HardMaxHosts       = 65536
	DefaultInterval    = 24 * time.Hour
	MinInterval        = time.Hour
	maxPorts           = 10000
)

// Normalized returns a copy with defaults filled in.
func (s Settings) Normalized() Settings {
	if s.Ports == "" {
		s.Ports = "common"
	}
	if s.Interval == "" {
		s.Interval = "24h"
	}
	if s.Rate <= 0 {
		s.Rate = DefaultRate
	}
	if s.Concurrency <= 0 {
		s.Concurrency = DefaultConcurrency
	}
	if s.TimeoutMS <= 0 {
		s.TimeoutMS = int(DefaultTimeout / time.Millisecond)
	}
	if s.MaxHosts <= 0 {
		s.MaxHosts = DefaultMaxHosts
	}
	return s
}

// Timeout is the per-connection timeout.
func (s Settings) Timeout() time.Duration {
	return time.Duration(s.Normalized().TimeoutMS) * time.Millisecond
}

// IntervalDuration parses Interval (default 24h).
func (s Settings) IntervalDuration() time.Duration {
	d, err := parseDuration(s.Normalized().Interval)
	if err != nil || d < MinInterval {
		return DefaultInterval
	}
	return d
}

// Validate checks the settings and returns a user-facing error.
func (s Settings) Validate() error {
	n := s.Normalized()
	if len(n.Targets) > 256 || len(n.Exclude) > 256 {
		return errors.New("at most 256 target and 256 exclusion entries")
	}
	if n.Enabled && len(n.Targets) == 0 {
		return errors.New("add at least one target (IP, CIDR or range) to enable scanning")
	}
	if n.MaxHosts > HardMaxHosts {
		return fmt.Errorf("max_hosts cannot exceed %d", HardMaxHosts)
	}
	if n.Rate > 2000 {
		return errors.New("rate cannot exceed 2000 connections per second")
	}
	if n.Concurrency > 1024 {
		return errors.New("concurrency cannot exceed 1024")
	}
	if n.TimeoutMS < 200 || n.TimeoutMS > 10000 {
		return errors.New("timeout_ms must be between 200 and 10000")
	}
	d, err := parseDuration(n.Interval)
	if err != nil {
		return fmt.Errorf("interval: %v", err)
	}
	if d < MinInterval {
		return errors.New("interval must be at least 1h")
	}
	if n.Window != "" {
		if _, _, err := parseWindow(n.Window); err != nil {
			return err
		}
	}
	if _, err := ParsePorts(n.Ports); err != nil {
		return err
	}
	targets, err := parseRanges(n.Targets)
	if err != nil {
		return fmt.Errorf("targets: %v", err)
	}
	if _, err := parseRanges(n.Exclude); err != nil {
		return fmt.Errorf("exclude: %v", err)
	}
	for _, r := range targets {
		if !n.AllowPublic && !(isInternal(r.lo) && isInternal(r.hi) && !r.spansPublic()) {
			return fmt.Errorf("%s is not a private address range; public targets need allow_public", r.src)
		}
	}
	if _, err := n.Hosts(); err != nil {
		return err
	}
	if n.Nuclei != nil && n.Nuclei.Severity != "" {
		for _, sv := range strings.Split(n.Nuclei.Severity, ",") {
			switch strings.TrimSpace(sv) {
			case "info", "low", "medium", "high", "critical":
			default:
				return fmt.Errorf("nuclei severity %q is not one of info, low, medium, high, critical", sv)
			}
		}
	}
	return nil
}

// InWindow reports whether t (local time) falls inside the scan window.
func (s Settings) InWindow(t time.Time) bool {
	if s.Window == "" {
		return true
	}
	from, to, err := parseWindow(s.Window)
	if err != nil {
		return true
	}
	m := t.Hour()*60 + t.Minute()
	if from <= to {
		return m >= from && m < to
	}
	return m >= from || m < to // wraps midnight
}

// Hosts expands targets minus exclusions, refusing sets larger than MaxHosts.
func (s Settings) Hosts() ([]netip.Addr, error) {
	n := s.Normalized()
	targets, err := parseRanges(n.Targets)
	if err != nil {
		return nil, err
	}
	excl, err := parseRanges(n.Exclude)
	if err != nil {
		return nil, err
	}
	seen := map[netip.Addr]bool{}
	var out []netip.Addr
	for _, r := range targets {
		if size := r.size(); size.Cmp(big.NewInt(int64(n.MaxHosts))) > 0 {
			return nil, fmt.Errorf("%s has %s addresses; the limit is %d (max_hosts)", r.src, size.String(), n.MaxHosts)
		}
		lo, hi := r.lo, r.hi
		// skip network and broadcast addresses of IPv4 CIDRs wider than /31
		if r.cidrBits > 0 && r.cidrBits < 31 && lo.Is4() {
			lo, hi = lo.Next(), hi.Prev()
		}
		for a := lo; a.IsValid() && a.Compare(hi) <= 0; a = a.Next() {
			if seen[a] || inAny(excl, a) {
				continue
			}
			seen[a] = true
			out = append(out, a)
			if len(out) > n.MaxHosts {
				return nil, fmt.Errorf("targets expand to more than %d addresses (max_hosts)", n.MaxHosts)
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Less(out[j]) })
	return out, nil
}

// --- address ranges

type addrRange struct {
	src      string
	lo, hi   netip.Addr
	cidrBits int
}

func (r addrRange) size() *big.Int {
	a, b := new(big.Int).SetBytes(r.lo.AsSlice()), new(big.Int).SetBytes(r.hi.AsSlice())
	return new(big.Int).Add(new(big.Int).Sub(b, a), big.NewInt(1))
}

// spansPublic catches ranges whose endpoints are private but which cross a
// public block (e.g. 10.0.0.0-192.168.255.255).
func (r addrRange) spansPublic() bool {
	if !r.lo.Is4() {
		return false
	}
	lo, hi := r.lo.As4(), r.hi.As4()
	return lo[0] != hi[0] && !(lo[0] == 10 && hi[0] == 10)
}

func inAny(rs []addrRange, a netip.Addr) bool {
	for _, r := range rs {
		if a.Compare(r.lo) >= 0 && a.Compare(r.hi) <= 0 {
			return true
		}
	}
	return false
}

func parseRanges(items []string) ([]addrRange, error) {
	var out []addrRange
	for _, raw := range items {
		s := strings.TrimSpace(raw)
		if s == "" {
			continue
		}
		switch {
		case strings.Contains(s, "/"):
			p, err := netip.ParsePrefix(s)
			if err != nil {
				return nil, fmt.Errorf("%q is not a valid CIDR", s)
			}
			p = p.Masked()
			out = append(out, addrRange{src: s, lo: p.Addr(), hi: lastAddr(p), cidrBits: p.Bits()})
		case strings.Contains(s, "-"):
			a, b, _ := strings.Cut(s, "-")
			lo, err1 := netip.ParseAddr(strings.TrimSpace(a))
			hiS := strings.TrimSpace(b)
			if lo.Is4() && !strings.Contains(hiS, ".") { // 10.0.0.10-50
				base := lo.As4()
				n, err := strconv.Atoi(hiS)
				if err != nil || n < 0 || n > 255 {
					return nil, fmt.Errorf("%q is not a valid range", s)
				}
				base[3] = byte(n)
				hiS = netip.AddrFrom4(base).String()
			}
			hi, err2 := netip.ParseAddr(hiS)
			if err1 != nil || err2 != nil || lo.Is4() != hi.Is4() || hi.Less(lo) {
				return nil, fmt.Errorf("%q is not a valid range", s)
			}
			out = append(out, addrRange{src: s, lo: lo.Unmap(), hi: hi.Unmap()})
		default:
			a, err := netip.ParseAddr(s)
			if err != nil {
				return nil, fmt.Errorf("%q is not an IP address, CIDR or range", s)
			}
			out = append(out, addrRange{src: s, lo: a.Unmap(), hi: a.Unmap()})
		}
	}
	return out, nil
}

func lastAddr(p netip.Prefix) netip.Addr {
	b := p.Addr().AsSlice()
	for i := p.Bits(); i < len(b)*8; i++ {
		b[i/8] |= 1 << (7 - uint(i%8))
	}
	a, _ := netip.AddrFromSlice(b)
	return a
}

var cgnat = netip.MustParsePrefix("100.64.0.0/10")

// isInternal: RFC 1918, ULA, loopback, link-local and CGNAT space.
func isInternal(a netip.Addr) bool {
	return a.IsPrivate() || a.IsLoopback() || a.IsLinkLocalUnicast() || cgnat.Contains(a)
}

// IsPublic reports whether an address is routable on the internet.
func IsPublic(ip string) bool {
	a, err := netip.ParseAddr(ip)
	return err == nil && !isInternal(a) && !a.IsUnspecified() && !a.IsMulticast()
}

func parseWindow(w string) (from, to int, err error) {
	a, b, ok := strings.Cut(strings.TrimSpace(w), "-")
	if !ok {
		return 0, 0, fmt.Errorf("window %q must look like 01:00-05:00", w)
	}
	pm := func(s string) (int, error) {
		t, err := time.Parse("15:04", strings.TrimSpace(s))
		if err != nil {
			return 0, fmt.Errorf("window %q must look like 01:00-05:00", w)
		}
		return t.Hour()*60 + t.Minute(), nil
	}
	if from, err = pm(a); err != nil {
		return
	}
	to, err = pm(b)
	if err == nil && from == to {
		err = fmt.Errorf("window %q is empty", w)
	}
	return
}

func parseDuration(s string) (time.Duration, error) {
	s = strings.TrimSpace(s)
	if strings.HasSuffix(s, "d") {
		n, err := strconv.Atoi(strings.TrimSuffix(s, "d"))
		if err != nil {
			return 0, fmt.Errorf("%q is not a duration", s)
		}
		return time.Duration(n) * 24 * time.Hour, nil
	}
	d, err := time.ParseDuration(s)
	if err != nil {
		return 0, fmt.Errorf("%q is not a duration (e.g. 12h, 1d, 7d)", s)
	}
	return d, nil
}

// ParsePorts expands a port profile or list.
func ParsePorts(spec string) ([]int, error) {
	switch strings.TrimSpace(spec) {
	case "", "common":
		return append([]int(nil), commonPorts...), nil
	case "extended":
		return mergePorts(commonPorts, extendedPorts), nil
	}
	seen := map[int]bool{}
	var out []int
	for _, part := range strings.Split(spec, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		lo, hi := part, part
		if a, b, ok := strings.Cut(part, "-"); ok {
			lo, hi = a, b
		}
		l, err1 := strconv.Atoi(strings.TrimSpace(lo))
		h, err2 := strconv.Atoi(strings.TrimSpace(hi))
		if err1 != nil || err2 != nil || l < 1 || h > 65535 || h < l {
			return nil, fmt.Errorf("ports: %q is not a port or range", part)
		}
		for p := l; p <= h; p++ {
			if !seen[p] {
				seen[p] = true
				out = append(out, p)
			}
		}
		if len(out) > maxPorts {
			return nil, fmt.Errorf("ports: more than %d ports", maxPorts)
		}
	}
	if len(out) == 0 {
		return nil, errors.New("ports: empty list")
	}
	sort.Ints(out)
	return out, nil
}

func mergePorts(a, b []int) []int {
	seen := map[int]bool{}
	var out []int
	for _, l := range [][]int{a, b} {
		for _, p := range l {
			if !seen[p] {
				seen[p] = true
				out = append(out, p)
			}
		}
	}
	sort.Ints(out)
	return out
}

// commonPorts: services that matter for exposure and patching on business networks.
var commonPorts = []int{
	21, 22, 23, 25, 53, 80, 81, 88, 110, 111, 135, 139, 143, 161, 389, 443, 445, 465, 514, 515, 548, 587, 623, 631, 636,
	873, 902, 990, 993, 995, 1080, 1194, 1433, 1521, 1723, 1883, 2049, 2082, 2083, 2181, 2375, 2376, 3000, 3128, 3268,
	3306, 3389, 4443, 4444, 5000, 5060, 5432, 5601, 5672, 5800, 5900, 5901, 5985, 5986, 6379, 6443, 7001, 7443, 8000,
	8008, 8009, 8080, 8081, 8088, 8443, 8834, 8888, 9000, 9090, 9100, 9200, 9300, 9443, 10000, 10443, 11211, 15672,
	27017, 50000,
}

var extendedPorts = []int{
	7, 9, 13, 19, 26, 37, 49, 79, 82, 83, 84, 85, 106, 113, 119, 144, 179, 199, 264, 427, 444, 497, 500, 513, 543, 544,
	554, 625, 646, 705, 711, 714, 749, 765, 777, 800, 808, 843, 888, 981, 1025, 1026, 1027, 1028, 1029, 1110, 1158, 1311,
	1352, 1434, 1500, 1720, 1755, 1801, 1900, 2000, 2001, 2100, 2103, 2121, 2222, 2301, 2323, 2381, 2601, 2604, 3001,
	3052, 3260, 3299, 3333, 3443, 3659, 3690, 3780, 4000, 4001, 4045, 4567, 4848, 4899, 5001, 5004, 5009, 5050, 5051,
	5190, 5222, 5269, 5357, 5555, 5631, 5666, 5671, 5800, 5802, 5938, 6000, 6001, 6002, 6060, 6080, 6101, 6346, 6667,
	7000, 7070, 7077, 7080, 7180, 7474, 7547, 7680, 7777, 8001, 8002, 8010, 8020, 8042, 8069, 8082, 8083, 8085, 8086,
	8089, 8090, 8091, 8099, 8180, 8181, 8222, 8291, 8333, 8400, 8444, 8500, 8530, 8531, 8600, 8649, 8686, 8800, 8880,
	8899, 8983, 9001, 9002, 9009, 9042, 9080, 9091, 9092, 9099, 9418, 9500, 9600, 9800, 9876, 9999, 10001, 10050,
	10051, 10250, 10255, 11000, 12000, 16992, 16993, 18080, 20000, 25565, 28017, 32400, 32768, 37777, 47001, 49152,
	49153, 49154, 49155, 49156, 50070, 54321, 55443, 60000, 61616,
}
