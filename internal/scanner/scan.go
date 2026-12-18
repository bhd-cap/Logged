package scanner

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

// EngineVersion identifies the built-in engine in results.
const EngineVersion = "logged-scanner/1.0"

// Scanner runs one scan with fixed settings.
type Scanner struct {
	S          Settings
	Ports      []int
	OnProgress func(Progress)

	// SNMPPort and Resolve exist for tests.
	SNMPPort int
	Resolve  bool
	now      func() time.Time

	tick     <-chan time.Time
	stopTick func()
	hostsUp  atomic.Int64
	open     atomic.Int64
}

// New validates settings and prepares a scanner.
func New(s Settings) (*Scanner, error) {
	if err := s.Validate(); err != nil {
		return nil, err
	}
	s = s.Normalized()
	ports, _ := ParsePorts(s.Ports)
	return &Scanner{S: s, Ports: ports, SNMPPort: 161, Resolve: true, now: time.Now}, nil
}

// discoveryPorts: answered (open or refused) by nearly every live host.
var discoveryPorts = []int{80, 443, 22, 445, 3389, 135, 139, 53, 8080, 23, 21, 25, 515, 9100, 8443, 5985}

// Run scans every target. A cancelled context returns what was found so far
// with Partial set.
func (sc *Scanner) Run(ctx context.Context) (*Result, error) {
	hosts, err := sc.S.Hosts()
	if err != nil {
		return nil, err
	}
	res := &Result{ScanID: newID(), Engine: EngineVersion, Started: sc.now().UTC(), Targets: sc.S.Targets,
		Ports: len(sc.Ports), HostsScanned: len(hosts)}
	t := time.NewTicker(time.Second / time.Duration(sc.S.Rate))
	sc.tick, sc.stopTick = t.C, t.Stop
	defer sc.stopTick()

	// 1. discovery (skipped for small jobs: the port scan itself is the discovery)
	up, discovered := hosts, false
	if len(hosts) > 16 && len(sc.Ports) > len(discoveryPorts) {
		up, discovered = sc.discover(ctx, hosts), true
	}

	// 2. TCP port scan
	openPorts := sc.portScan(ctx, up)

	// 3. identify services and run checks, per host
	var mu sync.Mutex
	var done atomic.Int64
	addrs := make([]netip.Addr, 0, len(openPorts))
	for a := range openPorts {
		addrs = append(addrs, a)
	}
	if !sc.S.SkipUDP && discovered {
		for _, a := range up { // live hosts with no open TCP port may still answer SNMP
			if _, ok := openPorts[a]; !ok {
				addrs = append(addrs, a)
			}
		}
	}
	sort.Slice(addrs, func(i, j int) bool { return addrs[i].Less(addrs[j]) })
	sc.progress("services", 0, len(addrs))
	sem := make(chan struct{}, max(4, min(32, sc.S.Concurrency/2)))
	var wg sync.WaitGroup
	for _, a := range addrs {
		if ctx.Err() != nil {
			break
		}
		wg.Add(1)
		sem <- struct{}{}
		go func(a netip.Addr) {
			defer wg.Done()
			defer func() { <-sem }()
			h := sc.inspectHost(ctx, a, openPorts[a])
			if len(h.Services) > 0 {
				mu.Lock()
				res.Hosts = append(res.Hosts, h)
				mu.Unlock()
			}
			sc.progress("services", int(done.Add(1)), len(addrs))
		}(a)
	}
	wg.Wait()
	sort.Slice(res.Hosts, func(i, j int) bool {
		a, _ := netip.ParseAddr(res.Hosts[i].IP)
		b, _ := netip.ParseAddr(res.Hosts[j].IP)
		return a.Less(b)
	})

	// 4. optional Nuclei on web services
	if n := sc.S.Nuclei; n != nil && n.Enabled && ctx.Err() == nil {
		sc.progress("nuclei", 0, 1)
		if err := runNuclei(ctx, *n, sc.S.Rate, res); err != nil {
			res.Error = "nuclei: " + err.Error()
		}
	}
	res.HostsUp = len(res.Hosts)
	res.Finished = sc.now().UTC()
	if ctx.Err() != nil {
		res.Partial = true
		if res.Error == "" {
			res.Error = "scan stopped before finishing: " + ctx.Err().Error()
		}
	}
	return res, nil
}

func (sc *Scanner) progress(phase string, done, total int) {
	if sc.OnProgress != nil {
		sc.OnProgress(Progress{Phase: phase, Done: done, Total: total, HostsUp: int(sc.hostsUp.Load()), OpenPorts: int(sc.open.Load())})
	}
}

// wait takes one token from the rate limiter.
func (sc *Scanner) wait(ctx context.Context) bool {
	select {
	case <-ctx.Done():
		return false
	case <-sc.tick:
		return true
	}
}

type dialResult int

const (
	dialOpen dialResult = iota
	dialRefused
	dialSilent
)

func (sc *Scanner) probe(ctx context.Context, a netip.Addr, port int) dialResult {
	if !sc.wait(ctx) {
		return dialSilent
	}
	d := net.Dialer{Timeout: sc.S.Timeout()}
	c, err := d.DialContext(ctx, "tcp", netip.AddrPortFrom(a, uint16(port)).String())
	if err == nil {
		c.Close()
		return dialOpen
	}
	if errors.Is(err, syscall.ECONNREFUSED) {
		return dialRefused
	}
	return dialSilent
}

func (sc *Scanner) discover(ctx context.Context, hosts []netip.Addr) []netip.Addr {
	var mu sync.Mutex
	var up []netip.Addr
	var done atomic.Int64
	sem := make(chan struct{}, sc.S.Concurrency)
	var wg sync.WaitGroup
	sc.progress("discovery", 0, len(hosts))
	for _, a := range hosts {
		if ctx.Err() != nil {
			break
		}
		wg.Add(1)
		sem <- struct{}{}
		go func(a netip.Addr) {
			defer wg.Done()
			defer func() { <-sem }()
			for _, p := range discoveryPorts {
				if r := sc.probe(ctx, a, p); r == dialOpen || r == dialRefused {
					mu.Lock()
					up = append(up, a)
					mu.Unlock()
					sc.hostsUp.Add(1)
					break
				}
				if ctx.Err() != nil {
					break
				}
			}
			sc.progress("discovery", int(done.Add(1)), len(hosts))
		}(a)
	}
	wg.Wait()
	sort.Slice(up, func(i, j int) bool { return up[i].Less(up[j]) })
	return up
}

func (sc *Scanner) portScan(ctx context.Context, hosts []netip.Addr) map[netip.Addr][]int {
	type job struct {
		a    netip.Addr
		port int
	}
	jobs := make(chan job)
	out := map[netip.Addr][]int{}
	var mu sync.Mutex
	var done atomic.Int64
	total := len(hosts) * len(sc.Ports)
	sc.progress("ports", 0, total)
	var wg sync.WaitGroup
	for w := 0; w < sc.S.Concurrency; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := range jobs {
				if sc.probe(ctx, j.a, j.port) == dialOpen {
					mu.Lock()
					out[j.a] = append(out[j.a], j.port)
					mu.Unlock()
					sc.open.Add(1)
				}
				if n := done.Add(1); n%256 == 0 || int(n) == total {
					sc.progress("ports", int(n), total)
				}
			}
		}()
	}
	// interleave hosts so no single device sees a burst of connections
feed:
	for _, p := range sc.Ports {
		for _, a := range hosts {
			select {
			case jobs <- job{a, p}:
			case <-ctx.Done():
				break feed
			}
		}
	}
	close(jobs)
	wg.Wait()
	for a := range out {
		sort.Ints(out[a])
	}
	return out
}

func (sc *Scanner) inspectHost(ctx context.Context, a netip.Addr, ports []int) Host {
	ip := a.String()
	h := Host{IP: ip}
	public := IsPublic(ip)
	for _, p := range ports {
		if ctx.Err() != nil {
			break
		}
		svc, fs := sc.identify(ctx, ip, p, public)
		h.Services = append(h.Services, svc)
		h.Findings = append(h.Findings, fs...)
	}
	if !sc.S.SkipUDP && ctx.Err() == nil {
		if svc, fs, ok := sc.snmp(ctx, ip, public); ok {
			h.Services = append(h.Services, svc)
			h.Findings = append(h.Findings, fs...)
		}
	}
	if len(h.Services) == 0 {
		return h
	}
	if sc.Resolve {
		rctx, cancel := context.WithTimeout(ctx, time.Second)
		if names, err := net.DefaultResolver.LookupAddr(rctx, ip); err == nil && len(names) > 0 {
			h.Hostname = strings.TrimSuffix(names[0], ".")
		}
		cancel()
	}
	if h.Hostname == "" {
		for _, s := range h.Services {
			if s.TLS != nil && len(s.TLS.DNSNames) > 0 && !strings.Contains(s.TLS.DNSNames[0], "*") {
				h.Hostname = s.TLS.DNSNames[0]
				break
			}
		}
	}
	h.OS = guessOS(h.Services)
	if public {
		h.Findings = append(h.Findings, exposureFindings(h.Services)...)
	}
	return h
}

// guessOS uses the strongest hint available; it is a label, not a fingerprint.
func guessOS(svcs []Service) string {
	ports := map[int]bool{}
	for _, s := range svcs {
		ports[s.Port] = true
		if s.Name == "snmp" && s.Banner != "" {
			return truncate(firstLine(s.Banner), 80)
		}
	}
	for _, s := range svcs {
		b := strings.ToLower(s.Banner)
		switch {
		case strings.Contains(b, "ubuntu"):
			return "Ubuntu Linux"
		case strings.Contains(b, "debian"):
			return "Debian Linux"
		case strings.Contains(b, "freebsd"):
			return "FreeBSD"
		}
		if s.Product == "Microsoft IIS" {
			return "Windows"
		}
	}
	if ports[445] && (ports[3389] || ports[135]) {
		return "Windows"
	}
	if ports[9100] && (ports[515] || ports[631]) {
		return "Printer"
	}
	return ""
}

// exposureFindings flags management and database services reachable from the internet.
func exposureFindings(svcs []Service) []Finding {
	risky := map[int]struct {
		name string
		sev  uint8
	}{
		21: {"FTP", SevMedium}, 23: {"Telnet", SevHigh}, 135: {"Microsoft RPC", SevHigh}, 139: {"NetBIOS", SevHigh},
		445: {"SMB file sharing", SevCritical}, 1433: {"Microsoft SQL Server", SevHigh}, 1521: {"Oracle database", SevHigh},
		2375: {"Docker API", SevCritical}, 3306: {"MySQL", SevHigh}, 3389: {"Remote Desktop (RDP)", SevHigh},
		5432: {"PostgreSQL", SevHigh}, 5900: {"VNC", SevHigh}, 5985: {"WinRM", SevHigh}, 5986: {"WinRM", SevHigh},
		6379: {"Redis", SevHigh}, 9200: {"Elasticsearch", SevHigh}, 10250: {"Kubernetes kubelet", SevHigh},
		11211: {"Memcached", SevHigh}, 27017: {"MongoDB", SevHigh},
	}
	var out []Finding
	for _, s := range svcs {
		if r, ok := risky[s.Port]; ok && s.Proto == "tcp" {
			out = append(out, Finding{Check: "lg-exposed-" + strconv.Itoa(s.Port), Title: r.name + " is reachable from the internet", Severity: r.sev,
				Port: s.Port, Proto: "tcp", Evidence: fmt.Sprintf("TCP %d accepted a connection from the scanner", s.Port),
				Solution: "Close the port on the firewall, or restrict it to known source addresses or a VPN."})
		}
	}
	return out
}

func newID() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}

func firstLine(s string) string {
	if i := strings.IndexAny(s, "\r\n"); i >= 0 {
		return s[:i]
	}
	return s
}
