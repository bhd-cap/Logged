package scanner

import "time"

// Result is one scan run, uploaded to the cloud as JSON.
type Result struct {
	ScanID       string    `json:"scan_id"`
	Engine       string    `json:"engine"`
	Started      time.Time `json:"started"`
	Finished     time.Time `json:"finished"`
	Targets      []string  `json:"targets"`
	Ports        int       `json:"ports"`         // ports probed per host
	HostsScanned int       `json:"hosts_scanned"` // addresses in scope
	HostsUp      int       `json:"hosts_up"`
	Requested    string    `json:"requested,omitempty"` // "scheduled" or the scan-now request id
	Partial      bool      `json:"partial,omitempty"`   // cancelled or timed out before finishing
	Error        string    `json:"error,omitempty"`
	Hosts        []Host    `json:"hosts"`
}

// Host is one responsive address.
type Host struct {
	IP       string    `json:"ip"`
	Hostname string    `json:"hostname,omitempty"`
	OS       string    `json:"os,omitempty"` // best guess from banners / SNMP sysDescr
	Services []Service `json:"services"`
	Findings []Finding `json:"findings,omitempty"`
}

// Service is an open port and what answers on it.
type Service struct {
	Port    int       `json:"port"`
	Proto   string    `json:"proto"` // tcp, udp
	Name    string    `json:"name"`  // ssh, http, https, smtp, …
	Product string    `json:"product,omitempty"`
	Version string    `json:"version,omitempty"`
	CPEs    []string  `json:"cpes,omitempty"` // CPE 2.3 names, only when the exact version is known
	Banner  string    `json:"banner,omitempty"`
	TLS     *TLSInfo  `json:"tls,omitempty"`
	HTTP    *HTTPInfo `json:"http,omitempty"`
}

// TLSInfo is what the TLS handshake revealed.
type TLSInfo struct {
	Version    string    `json:"version"`
	Subject    string    `json:"subject,omitempty"`
	Issuer     string    `json:"issuer,omitempty"`
	DNSNames   []string  `json:"dns_names,omitempty"`
	NotAfter   time.Time `json:"not_after,omitzero"`
	SelfSigned bool      `json:"self_signed,omitempty"`
	Legacy     []string  `json:"legacy,omitempty"` // TLS 1.0 / 1.1 also accepted
}

// HTTPInfo is the response to GET /.
type HTTPInfo struct {
	Status    int    `json:"status"`
	Server    string `json:"server,omitempty"`
	PoweredBy string `json:"powered_by,omitempty"`
	Title     string `json:"title,omitempty"`
}

// Finding is a confirmed issue from a built-in check or Nuclei. CVEs that follow
// from a product version are matched in the cloud, not here.
type Finding struct {
	Check    string   `json:"check"` // stable id, e.g. lg-tls-expired, nuclei:<template-id>
	Title    string   `json:"title"`
	Severity uint8    `json:"severity"` // 1 info … 5 critical
	Port     int      `json:"port,omitempty"`
	Proto    string   `json:"proto,omitempty"`
	Evidence string   `json:"evidence,omitempty"`
	Solution string   `json:"solution,omitempty"`
	CVEs     []string `json:"cves,omitempty"`
}

// Severity levels (same scale as Logged events).
const (
	SevInfo     uint8 = 1
	SevLow      uint8 = 2
	SevMedium   uint8 = 3
	SevHigh     uint8 = 4
	SevCritical uint8 = 5
)

// Progress is reported in collector heartbeats while a scan runs.
type Progress struct {
	Phase     string `json:"phase"` // discovery, ports, services, nuclei
	Done      int    `json:"done"`
	Total     int    `json:"total"`
	HostsUp   int    `json:"hosts_up"`
	OpenPorts int    `json:"open_ports"`
}

// Status is the collector's scanner state, reported in every heartbeat.
type Status struct {
	Version        int       `json:"version"` // central settings version applied
	Enabled        bool      `json:"enabled"`
	Running        bool      `json:"running"`
	Progress       *Progress `json:"progress,omitempty"`
	LastStarted    time.Time `json:"last_started,omitzero"`
	LastFinished   time.Time `json:"last_finished,omitzero"`
	LastScanID     string    `json:"last_scan_id,omitempty"`
	LastHostsUp    int       `json:"last_hosts_up"`
	LastFindings   int       `json:"last_findings"`
	LastError      string    `json:"last_error,omitempty"`
	NextRun        time.Time `json:"next_run,omitzero"`
	PendingUpload  bool      `json:"pending_upload,omitempty"`
	HandledRequest string    `json:"handled_request,omitempty"`
}

// NextRun is when a scheduled scan next becomes due (inside the window).
func (s Settings) NextRun(last, now time.Time) time.Time {
	if !s.Enabled {
		return time.Time{}
	}
	next := now
	if !last.IsZero() && last.Add(s.IntervalDuration()).After(now) {
		next = last.Add(s.IntervalDuration())
	}
	next = next.Truncate(time.Minute)
	for i := 0; i < 24*60 && !s.InWindow(next.Local()); i++ {
		next = next.Add(time.Minute)
	}
	return next
}
