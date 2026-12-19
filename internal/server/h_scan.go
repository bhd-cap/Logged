package server

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/bhd-cap/logged/internal/meta"
	"github.com/bhd-cap/logged/internal/scanner"
	"github.com/bhd-cap/logged/internal/schema"
	"github.com/bhd-cap/logged/internal/vulndb"
)

// CVELookup is satisfied by *vulndb.Client (an interface so tests can stub it).
type CVELookup interface {
	Lookup(ctx context.Context, cpe string) ([]vulndb.CVE, error)
}

var scanIDRe = regexp.MustCompile(`^[0-9a-f]{32}$`)

// POST /api/v1/collectors/scan-results — a collector uploads a finished scan
// (gzip JSON of scanner.Result). Processing is asynchronous: CVE lookups for a
// large network take a while, and the collector only needs to know it landed.
func (s *Server) scanResults(w http.ResponseWriter, r *http.Request) {
	c, err := s.Meta.VerifyCollectorToken(r.Context(), bearer(r))
	if err != nil {
		writeErr(w, 401, "invalid collector token")
		return
	}
	if !s.Pipe.KnownTenant(c.TenantID) {
		writeErr(w, 403, "tenant inactive")
		return
	}
	rd, done, err := bodyReader(r)
	if err != nil {
		writeErr(w, 400, "bad gzip body")
		return
	}
	defer done()
	var res scanner.Result
	if err := json.NewDecoder(rd).Decode(&res); err != nil {
		writeErr(w, 400, "invalid scan result")
		return
	}
	if err := sanitizeScan(&res); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if old, err := s.Meta.GetScan(r.Context(), meta.AllScope, res.ScanID); err == nil && old.TenantID == c.TenantID {
		writeJSON(w, 200, map[string]any{"scan_id": res.ScanID, "status": old.Status, "duplicate": true}) // retried upload
		return
	}
	run := &meta.ScanRun{ID: res.ScanID, TenantID: c.TenantID, CollectorID: c.ID, CollectorName: c.Name, Requested: res.Requested,
		Engine: res.Engine, Started: res.Started, Finished: res.Finished, Received: time.Now().UTC(), Targets: res.Targets,
		Ports: res.Ports, HostsScanned: res.HostsScanned, HostsUp: len(res.Hosts), Partial: res.Partial, Error: res.Error,
		Status: "processing", Findings: map[string]int{}}
	for _, h := range res.Hosts {
		run.Services += len(h.Services)
	}
	if err := s.Meta.PutScan(r.Context(), run); err != nil {
		writeErr(w, 500, "internal error")
		return
	}
	runID := run.ID
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
		defer cancel()
		if err := s.processScan(ctx, c, &res, run); err != nil {
			slog.Error("scan processing failed", "scan", run.ID, "tenant", run.TenantID, "err", err)
			run.Status, run.Error = "error", strings.TrimSpace(run.Error+" processing: "+err.Error())
			_ = s.Meta.PutScan(context.Background(), run)
		}
	}()
	writeJSON(w, 202, map[string]any{"scan_id": runID, "status": "processing"})
}

// sanitizeScan bounds and cleans a collector's result before anything is stored.
func sanitizeScan(res *scanner.Result) error {
	if !scanIDRe.MatchString(res.ScanID) {
		return fmt.Errorf("scan_id must be 32 hex characters")
	}
	if len(res.Hosts) > scanner.HardMaxHosts {
		return fmt.Errorf("too many hosts")
	}
	if res.Finished.IsZero() || res.Started.IsZero() || res.Finished.Before(res.Started) {
		return fmt.Errorf("started/finished missing or inverted")
	}
	res.Engine, res.Requested, res.Error = truncate(res.Engine, 64), truncate(res.Requested, 64), truncate(res.Error, 500)
	if len(res.Targets) > 256 {
		res.Targets = res.Targets[:256]
	}
	for i := range res.Hosts {
		h := &res.Hosts[i]
		a, err := netip.ParseAddr(h.IP)
		if err != nil {
			return fmt.Errorf("host %q is not an IP address", truncate(h.IP, 64))
		}
		h.IP = a.Unmap().String()
		h.Hostname, h.OS = truncate(h.Hostname, 255), truncate(h.OS, 120)
		if len(h.Services) > 2000 {
			h.Services = h.Services[:2000]
		}
		if len(h.Findings) > 1000 {
			h.Findings = h.Findings[:1000]
		}
		for j := range h.Services {
			sv := &h.Services[j]
			sv.Name, sv.Product, sv.Version, sv.Banner = truncate(sv.Name, 40), truncate(sv.Product, 80), truncate(sv.Version, 60), truncate(sv.Banner, 300)
			if sv.Proto != "udp" {
				sv.Proto = "tcp"
			}
			var cpes []string
			for _, c := range sv.CPEs {
				if strings.HasPrefix(c, "cpe:2.3:") && len(c) <= 200 && len(cpes) < 8 {
					cpes = append(cpes, c)
				}
			}
			sv.CPEs = cpes
		}
		for j := range h.Findings {
			f := &h.Findings[j]
			f.Check, f.Title, f.Evidence, f.Solution = truncate(f.Check, 120), truncate(f.Title, 200), truncate(f.Evidence, 500), truncate(f.Solution, 800)
			f.Severity = min(max(f.Severity, schema.SevInfo), schema.SevCritical)
			if f.Proto != "udp" {
				f.Proto = "tcp"
			}
			if len(f.CVEs) > 10 {
				f.CVEs = f.CVEs[:10]
			}
		}
	}
	return nil
}

// cveTitle: "Apache HTTP Server 2.4.29: <first sentence of the CVE summary>".
func cveTitle(product, version, summary string) string {
	s := strings.Join(strings.Fields(summary), " ")
	if i := strings.Index(s, ". "); i > 0 && i < 200 {
		s = s[:i]
	}
	return truncate(strings.TrimSpace(product+" "+version)+": "+s, 200)
}

func sevFromCVSS(cvss float64, kev bool) uint8 {
	var sev uint8
	switch {
	case cvss >= 9:
		sev = schema.SevCritical
	case cvss >= 7:
		sev = schema.SevHigh
	case cvss >= 4:
		sev = schema.SevMedium
	case cvss > 0:
		sev = schema.SevLow
	default:
		sev = schema.SevInfo
	}
	if kev && sev < schema.SevHigh {
		sev = schema.SevHigh // exploited in the wild outranks its base score
	}
	return sev
}

const maxCVEsPerService = 50

// processScan turns a scan into assets, findings and events, and closes
// findings a complete scan no longer sees on a host that answered.
func (s *Server) processScan(ctx context.Context, c *meta.Collector, res *scanner.Result, run *meta.ScanRun) error {
	tenant := c.TenantID
	scope := meta.Scope{Tenants: []string{tenant}}
	now := time.Now().UTC()
	cveCache := map[string][]vulndb.CVE{}
	lookup := func(cpe string) []vulndb.CVE {
		if s.CVE == nil {
			return nil
		}
		if v, ok := cveCache[cpe]; ok {
			return v
		}
		run.CVELookups++
		v, err := s.CVE.Lookup(ctx, cpe)
		if err != nil {
			slog.Warn("cve lookup failed", "cpe", cpe, "err", err)
		}
		cveCache[cpe] = v
		return v
	}

	seen := map[string]bool{}    // finding ids on this scan
	scanned := map[string]bool{} // host IPs that answered
	var evs []schema.Event
	var newFindings []*meta.Vulnerability
	for _, h := range res.Hosts {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		scanned[h.IP] = true
		var vulns []*meta.Vulnerability
		for _, f := range h.Findings {
			v := &meta.Vulnerability{TenantID: tenant, AssetIP: h.IP, AssetHost: h.Hostname, Port: f.Port, Proto: f.Proto, Check: f.Check,
				Title: f.Title, Severity: f.Severity, Evidence: f.Evidence, Solution: f.Solution, Confidence: "confirmed",
				Scanner: "logged", CollectorID: c.ID, ScanID: run.ID, LastSeen: res.Finished}
			if len(f.CVEs) > 0 {
				v.CVE = f.CVEs[0]
			}
			vulns = append(vulns, v)
		}
		for _, sv := range h.Services {
			var matched []vulndb.CVE
			cpeOf := map[string]string{}
			for _, cpe := range sv.CPEs {
				for _, cv := range lookup(cpe) {
					if _, dup := cpeOf[cv.ID]; !dup {
						cpeOf[cv.ID] = cpe
						matched = append(matched, cv)
					}
				}
			}
			sort.SliceStable(matched, func(i, j int) bool {
				if matched[i].KEV != matched[j].KEV {
					return matched[i].KEV
				}
				return matched[i].CVSS > matched[j].CVSS
			})
			if len(matched) > maxCVEsPerService {
				matched = matched[:maxCVEsPerService]
			}
			for _, cv := range matched {
				evidence := sv.Banner
				if evidence == "" {
					evidence = strings.TrimSpace(sv.Product + " " + sv.Version)
				}
				vulns = append(vulns, &meta.Vulnerability{TenantID: tenant, AssetIP: h.IP, AssetHost: h.Hostname, Port: sv.Port, Proto: sv.Proto,
					Check: "cve", CVE: cv.ID, Title: cveTitle(sv.Product, sv.Version, cv.Summary), Severity: sevFromCVSS(cv.CVSS, cv.KEV),
					CVSS: cv.CVSS, EPSS: cv.EPSS, KEV: cv.KEV, Product: sv.Product, Version: sv.Version, CPE: cpeOf[cv.ID],
					Evidence: "Version reported by the service: " + truncate(evidence, 200), Confidence: "version", References: cv.References,
					Solution: fmt.Sprintf("Upgrade %s to a release that fixes %s. Linux distributions often backport fixes without changing the upstream version, so confirm against the vendor's package advisory before treating this as exposed.", sv.Product, cv.ID),
					Scanner:  "logged", CollectorID: c.ID, ScanID: run.ID, LastSeen: res.Finished})
			}
		}
		for _, v := range vulns {
			fresh, err := s.Meta.UpsertScanFinding(ctx, v)
			if err != nil {
				return err
			}
			seen[v.ID] = true
			if fresh {
				newFindings = append(newFindings, v)
			}
		}
		// asset inventory
		a := &meta.Asset{TenantID: tenant, IP: h.IP, Hostname: h.Hostname, OS: h.OS, Services: h.Services, CollectorID: c.ID,
			LastScanID: run.ID, FirstSeen: res.Finished, LastSeen: res.Finished}
		if cur, err := s.Meta.GetAsset(ctx, meta.AllScope, meta.AssetID(tenant, h.IP)); err == nil {
			a.FirstSeen = cur.FirstSeen
			if a.Hostname == "" {
				a.Hostname = cur.Hostname
			}
		}
		if err := s.Meta.PutAsset(ctx, a); err != nil {
			return err
		}
	}

	// close what a complete scan no longer finds on hosts that answered
	open, err := s.Meta.ListVulnerabilities(ctx, scope, "open", 200000)
	if err != nil {
		return err
	}
	perAsset := map[string]map[string]int{}
	kev := map[string]bool{}
	for i := range open {
		v := &open[i]
		if v.Scanner != "logged" || !scanned[v.AssetIP] {
			continue
		}
		if !seen[v.ID] && !res.Partial {
			v.Status, v.FixedAt = "fixed", now
			if err := s.Meta.PutVulnerability(ctx, v); err != nil {
				return err
			}
			run.FixedFindings++
			continue
		}
		sevName := schema.SeverityName(v.Severity)
		run.Findings[sevName]++
		if perAsset[v.AssetIP] == nil {
			perAsset[v.AssetIP] = map[string]int{}
		}
		perAsset[v.AssetIP][sevName]++
		if v.KEV {
			kev[v.AssetIP] = true
		}
	}
	for ip := range scanned {
		a, err := s.Meta.GetAsset(ctx, meta.AllScope, meta.AssetID(tenant, ip))
		if err != nil {
			continue
		}
		a.OpenFindings, a.KEV = perAsset[ip], kev[ip]
		if a.OpenFindings == nil {
			a.OpenFindings = map[string]int{}
		}
		if err := s.Meta.PutAsset(ctx, a); err != nil {
			return err
		}
	}

	// events: every new (or returning) finding, plus one summary per scan
	for _, v := range newFindings {
		ev := schema.Event{Timestamp: res.Finished, SourceType: "logged_scanner", Vendor: "BlackHawk Data", Product: "Logged scanner",
			Category: schema.CatVulnerability, Severity: v.Severity, Action: "vulnerability-found", DstIP: v.AssetIP, DstPort: uint16(v.Port),
			Host: v.AssetHost, Signature: v.Title, SignatureID: firstNonEmpty(v.CVE, v.Check), Message: fmt.Sprintf("%s on %s:%d", v.Title, v.AssetIP, v.Port)}
		ev.SetAttr("check", v.Check)
		ev.SetAttr("confidence", v.Confidence)
		if v.CVE != "" {
			ev.SetAttr("cve", v.CVE)
			ev.SetAttr("cvss", fmt.Sprintf("%.1f", v.CVSS))
		}
		if v.KEV {
			ev.SetAttr("kev", "true")
		}
		ev.SetAttr("scan_id", run.ID)
		evs = append(evs, ev)
	}
	sum := schema.Event{Timestamp: res.Finished, SourceType: "logged_scanner", Vendor: "BlackHawk Data", Product: "Logged scanner",
		Category: schema.CatVulnerability, Severity: schema.SevInfo, Action: "scan-completed", Host: c.Name,
		Message: fmt.Sprintf("Network scan by %s: %d of %d addresses answered, %d services, %d new and %d fixed findings",
			c.Name, run.HostsUp, run.HostsScanned, run.Services, len(newFindings), run.FixedFindings)}
	sum.SetAttr("scan_id", run.ID)
	evs = append(evs, sum)
	if _, err := s.Pipe.SubmitEvents(tenant, evs); err != nil {
		slog.Warn("scan events not queued", "scan", run.ID, "err", err)
	}

	run.NewFindings, run.Status = len(newFindings), "complete"
	if err := s.Meta.PutScan(ctx, run); err != nil {
		return err
	}
	s.refreshHostRisk(ctx, tenant)
	return nil
}

// refreshHostRisk re-scores open incidents after a tenant's findings change.
func (s *Server) refreshHostRisk(ctx context.Context, tenant string) {
	if s.Corr == nil {
		return
	}
	if n, err := s.Corr.RefreshHostRisk(ctx, tenant); err != nil {
		slog.Warn("host risk refresh failed", "tenant", tenant, "err", err)
	} else if n > 0 {
		slog.Info("incidents re-scored for host risk", "tenant", tenant, "incidents", n)
	}
}

// GET /tenants/{tenant}/scans
func (s *Server) listScans(w http.ResponseWriter, r *http.Request, rc *reqCtx) error {
	runs, err := s.Meta.ListScans(r.Context(), rc.MS, r.URL.Query().Get("collector_id"), intParam(r, "limit", 50, 500))
	if err != nil {
		return err
	}
	writeJSON(w, 200, map[string]any{"scans": runs})
	return nil
}

// GET /tenants/{tenant}/assets
func (s *Server) listAssets(w http.ResponseWriter, r *http.Request, rc *reqCtx) error {
	as, err := s.Meta.ListAssets(r.Context(), rc.MS, intParam(r, "limit", 2000, 20000))
	if err != nil {
		return err
	}
	writeJSON(w, 200, map[string]any{"assets": as})
	return nil
}

// PATCH /tenants/{tenant}/vulnerabilities/{id} {status, note}
func (s *Server) patchVuln(w http.ResponseWriter, r *http.Request, rc *reqCtx) error {
	v, err := s.Meta.GetVulnerability(r.Context(), rc.MS, r.PathValue("id"))
	if err != nil {
		return err
	}
	var b struct {
		Status string  `json:"status"`
		Note   *string `json:"note"`
	}
	if err := decode(r, &b); err != nil {
		return err
	}
	switch b.Status {
	case "open", "fixed":
	case "accepted":
		if (b.Note == nil || strings.TrimSpace(*b.Note) == "") && strings.TrimSpace(v.Note) == "" {
			return errf(400, "accepting a risk needs a note explaining why")
		}
	default:
		return errf(400, "status must be open, accepted or fixed")
	}
	v.Status = b.Status
	if b.Note != nil {
		v.Note = truncate(strings.TrimSpace(*b.Note), 1000)
	}
	v.FixedAt = time.Time{}
	if b.Status == "fixed" {
		v.FixedAt = time.Now().UTC()
	}
	if err := s.Meta.PutVulnerability(r.Context(), v); err != nil {
		return err
	}
	s.audit(r, rc, v.TenantID, "update", "vulnerability", v.ID, b.Status+": "+firstNonEmpty(v.CVE, v.Check, v.Title))
	s.refreshHostRisk(r.Context(), v.TenantID)
	writeJSON(w, 200, map[string]any{"vulnerability": v})
	return nil
}

// POST /tenants/{tenant}/collectors/{id}/scan — "scan now".
func (s *Server) requestScan(w http.ResponseWriter, r *http.Request, rc *reqCtx) error {
	c, err := s.Meta.GetCollector(r.Context(), rc.MS, r.PathValue("id"))
	if err != nil {
		return err
	}
	if c.Scan == nil || !c.Scan.Enabled {
		return errf(400, "turn scanning on for this collector first")
	}
	c.ScanRequest = newRequestID()
	if err := s.Meta.PutCollector(r.Context(), c); err != nil {
		return err
	}
	s.audit(r, rc, c.TenantID, "scan", "collector", c.ID, c.Name)
	writeJSON(w, 202, map[string]any{"request": c.ScanRequest, "collector": c.Public()})
	return nil
}

func newRequestID() string {
	return fmt.Sprintf("now-%d", time.Now().UnixNano())
}

// IngestScan stores and processes a scan synchronously (demo seeding, tools).
func (s *Server) IngestScan(ctx context.Context, c *meta.Collector, res *scanner.Result) error {
	if err := sanitizeScan(res); err != nil {
		return err
	}
	run := &meta.ScanRun{ID: res.ScanID, TenantID: c.TenantID, CollectorID: c.ID, CollectorName: c.Name, Requested: res.Requested,
		Engine: res.Engine, Started: res.Started, Finished: res.Finished, Received: res.Finished, Targets: res.Targets,
		Ports: res.Ports, HostsScanned: res.HostsScanned, HostsUp: len(res.Hosts), Partial: res.Partial, Error: res.Error,
		Status: "processing", Findings: map[string]int{}}
	for _, h := range res.Hosts {
		run.Services += len(h.Services)
	}
	return s.processScan(ctx, c, res, run)
}
