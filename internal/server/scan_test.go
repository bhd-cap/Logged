package server

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/bhd-cap/logged/internal/detect"
	"github.com/bhd-cap/logged/internal/scanner"
	"github.com/bhd-cap/logged/internal/vulndb"
	"gopkg.in/yaml.v3"
)

type stubCVE map[string][]vulndb.CVE

func (s stubCVE) Lookup(_ context.Context, cpe string) ([]vulndb.CVE, error) { return s[cpe], nil }

func postScan(t *testing.T, e *env, tok string, res scanner.Result) (int, map[string]any) {
	t.Helper()
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	_ = json.NewEncoder(zw).Encode(res)
	zw.Close()
	req, _ := http.NewRequest("POST", e.srv.URL+"/api/v1/collectors/scan-results", &buf)
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set("Content-Encoding", "gzip")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var out map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&out)
	return resp.StatusCode, out
}

func heartbeat(t *testing.T, e *env, tok string, scanVersion int) map[string]any {
	t.Helper()
	b, _ := json.Marshal(map[string]any{"version": "1.0.0", "hostname": "hq", "config_version": 0, "scan_version": scanVersion,
		"stats": map[string]any{"scan": map[string]any{"version": scanVersion, "enabled": true}}})
	req, _ := http.NewRequest("POST", e.srv.URL+"/api/v1/collectors/heartbeat", bytes.NewReader(b))
	req.Header.Set("Authorization", "Bearer "+tok)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var out map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&out)
	return out
}

func scanResult(id string, partial bool, hosts ...scanner.Host) scanner.Result {
	now := time.Now().UTC()
	return scanner.Result{ScanID: id, Engine: scanner.EngineVersion, Started: now.Add(-time.Minute), Finished: now, Targets: []string{"10.0.0.0/24"},
		Ports: 85, HostsScanned: 254, HostsUp: len(hosts), Partial: partial, Hosts: hosts}
}

func waitScan(t *testing.T, c *client, id string) map[string]any {
	t.Helper()
	for i := 0; i < 100; i++ {
		_, d := c.do("GET", "/api/v1/tenants/acme/scans", nil)
		for _, s := range d["scans"].([]any) {
			m := s.(map[string]any)
			if m["id"] == id && m["status"] != "processing" {
				return m
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("scan %s never finished processing", id)
	return nil
}

func TestScanSettingsIngestAndLifecycle(t *testing.T) {
	e := setup(t)
	e.s.CVE = stubCVE{"cpe:2.3:a:openbsd:openssh:7.4": {
		{ID: "CVE-2023-38408", Summary: "The PKCS#11 feature in ssh-agent has an insufficiently trustworthy search path. Remote code execution.", CVSS: 9.8, EPSS: 0.3},
		{ID: "CVE-2021-41617", Summary: "sshd privilege escalation.", CVSS: 7.0, KEV: true},
	}}
	admin := e.login("admin@bh.test")
	tadmin := e.login("tadmin@acme.test")
	code, d := admin.do("POST", "/api/v1/tenants/acme/collectors", map[string]any{"name": "hq"})
	if code != 201 {
		t.Fatalf("collector: %d %v", code, d)
	}
	tok := d["token"].(string)
	cid := d["collector"].(map[string]any)["id"].(string)
	path := "/api/v1/tenants/acme/collectors/" + cid

	// settings: validated, provider-only
	if code, d := admin.do("PATCH", path, map[string]any{"scan": map[string]any{"enabled": true, "targets": []string{"8.8.8.0/24"}}}); code != 400 {
		t.Fatalf("public target accepted: %d %v", code, d)
	}
	if code, _ := admin.do("PATCH", path, map[string]any{"scan": map[string]any{"enabled": true, "targets": []string{"10.0.0.0/24"}, "bogus": 1}}); code != 400 {
		t.Fatal("unknown field accepted")
	}
	if code, _ := tadmin.do("PATCH", path, map[string]any{"scan": map[string]any{"enabled": true, "targets": []string{"10.0.0.0/24"}}}); code != 403 {
		t.Fatalf("client admin changed scan settings: %d", code)
	}
	if code, _ := tadmin.do("POST", path+"/scan", nil); code != 403 {
		t.Fatal("client admin started a scan")
	}
	if code, _ := admin.do("POST", path+"/scan", nil); code != 400 {
		t.Fatal("scan-now without settings should be refused")
	}
	if code, d := admin.do("PATCH", path, map[string]any{"scan": map[string]any{"enabled": true, "targets": []string{"10.0.0.0/24"}, "window": "01:00-05:00"}}); code != 200 {
		t.Fatalf("settings: %d %v", code, d)
	}
	hb := heartbeat(t, e, tok, 0)
	if hb["scan_version"].(float64) != 1 || hb["scan"].(map[string]any)["window"] != "01:00-05:00" {
		t.Fatalf("heartbeat scan settings: %v", hb)
	}
	if hb := heartbeat(t, e, tok, 1); hb["scan"] != nil {
		t.Fatal("settings resent although the collector has them")
	}
	code, d = admin.do("POST", path+"/scan", nil)
	if code != 202 {
		t.Fatalf("scan now: %d %v", code, d)
	}
	if hb := heartbeat(t, e, tok, 1); hb["scan_request"] != d["request"] {
		t.Fatalf("scan request not delivered: %v", hb)
	}

	// first scan: telnet + OpenSSH 7.4 with two CVEs
	ssh := scanner.Service{Port: 22, Proto: "tcp", Name: "ssh", Product: "OpenSSH", Version: "7.4", Banner: "SSH-2.0-OpenSSH_7.4",
		CPEs: []string{"cpe:2.3:a:openbsd:openssh:7.4"}}
	telnet := scanner.Finding{Check: "lg-telnet", Title: "Telnet is enabled", Severity: 3, Port: 23, Proto: "tcp", Evidence: "IAC"}
	host := scanner.Host{IP: "10.0.0.5", Hostname: "sw-core", Services: []scanner.Service{ssh, {Port: 23, Proto: "tcp", Name: "telnet"}},
		Findings: []scanner.Finding{telnet}}
	id1 := strings.Repeat("a", 32)
	if code, d := postScan(t, e, tok, scanResult(id1, false, host)); code != 202 {
		t.Fatalf("scan upload: %d %v", code, d)
	}
	run := waitScan(t, admin, id1)
	if run["status"] != "complete" || run["new_findings"].(float64) != 3 || run["services"].(float64) != 2 {
		t.Fatalf("run: %v", run)
	}
	if code, d := postScan(t, e, tok, scanResult(id1, false, host)); code != 200 || d["duplicate"] != true {
		t.Fatalf("retried upload: %d %v", code, d)
	}
	_, vd := admin.do("GET", "/api/v1/tenants/acme/vulnerabilities?status=open", nil)
	vulns := vd["vulnerabilities"].([]any)
	byKey := map[string]map[string]any{}
	for _, v := range vulns {
		m := v.(map[string]any)
		byKey[firstNonEmpty(strOf(m["cve"]), strOf(m["check"]))] = m
	}
	if len(vulns) != 3 {
		t.Fatalf("vulns: %v", vulns)
	}
	kev := byKey["CVE-2021-41617"]
	if kev["kev"] != true || kev["severity"].(float64) != 4 || kev["confidence"] != "version" || kev["asset_host"] != "sw-core" {
		t.Fatalf("kev finding: %v", kev)
	}
	if byKey["CVE-2023-38408"]["severity"].(float64) != 5 || !strings.HasPrefix(byKey["CVE-2023-38408"]["title"].(string), "OpenSSH 7.4: The PKCS#11") {
		t.Fatalf("cve title/severity: %v", byKey["CVE-2023-38408"])
	}
	if byKey["lg-telnet"]["confidence"] != "confirmed" {
		t.Fatalf("telnet: %v", byKey["lg-telnet"])
	}
	_, ad := admin.do("GET", "/api/v1/tenants/acme/assets", nil)
	assets := ad["assets"].([]any)
	if len(assets) != 1 {
		t.Fatalf("assets: %v", ad)
	}
	a := assets[0].(map[string]any)
	if a["ip"] != "10.0.0.5" || a["kev"] != true || a["open_findings"].(map[string]any)["critical"].(float64) != 1 {
		t.Fatalf("asset: %v", a)
	}
	// findings are events too (searchable, usable by detection rules)
	time.Sleep(150 * time.Millisecond)
	_, sd := admin.do("POST", "/api/v1/tenants/acme/search", map[string]any{"query": "source_type:logged_scanner action:vulnerability-found", "range": "1h"})
	if n := len(sd["events"].([]any)); n != 3 {
		t.Fatalf("finding events: %d %v", n, sd)
	}

	// accept one risk (note required), then scan again without telnet
	tid := byKey["lg-telnet"]["id"].(string)
	cveID := byKey["CVE-2021-41617"]["id"].(string)
	if code, _ := admin.do("PATCH", "/api/v1/tenants/acme/vulnerabilities/"+cveID, map[string]any{"status": "accepted"}); code != 400 {
		t.Fatal("accepted without a note")
	}
	if code, _ := admin.do("PATCH", "/api/v1/tenants/acme/vulnerabilities/"+cveID, map[string]any{"status": "accepted", "note": "Isolated management VLAN; upgrade scheduled Q1"}); code != 200 {
		t.Fatal("accept")
	}
	host2 := host
	host2.Findings, host2.Services = nil, []scanner.Service{ssh}
	id2 := strings.Repeat("b", 32)
	postScan(t, e, tok, scanResult(id2, false, host2))
	run = waitScan(t, admin, id2)
	if run["fixed_findings"].(float64) != 1 || run["new_findings"].(float64) != 0 {
		t.Fatalf("second run: %v", run)
	}
	_, vd = admin.do("GET", "/api/v1/tenants/acme/vulnerabilities", nil)
	status := map[string]string{}
	for _, v := range vd["vulnerabilities"].([]any) {
		m := v.(map[string]any)
		status[m["id"].(string)] = m["status"].(string)
	}
	if status[tid] != "fixed" || status[cveID] != "accepted" {
		t.Fatalf("statuses after rescan: %v", status)
	}

	// a partial scan never closes anything; telnet returning reopens it
	postScan(t, e, tok, scanResult(strings.Repeat("c", 32), true, scanner.Host{IP: "10.0.0.5", Services: []scanner.Service{ssh}}))
	if run := waitScan(t, admin, strings.Repeat("c", 32)); run["fixed_findings"].(float64) != 0 {
		t.Fatalf("partial scan fixed findings: %v", run)
	}
	postScan(t, e, tok, scanResult(strings.Repeat("d", 32), false, host))
	if run := waitScan(t, admin, strings.Repeat("d", 32)); run["new_findings"].(float64) != 1 {
		t.Fatalf("reopened finding should count as new: %v", run)
	}

	// isolation: globex sees none of it; a viewer can read but not change
	other := e.login("viewer@acme.test")
	if code, d := other.do("GET", "/api/v1/tenants/globex/assets", nil); code != 403 && len(d["assets"].([]any)) != 0 {
		t.Fatalf("cross-tenant assets: %d %v", code, d)
	}
	if code, _ := other.do("PATCH", "/api/v1/tenants/acme/vulnerabilities/"+tid, map[string]any{"status": "fixed"}); code != 403 {
		t.Fatal("viewer changed a finding")
	}

	// malformed uploads
	bad := scanResult("not-an-id", false)
	if code, _ := postScan(t, e, tok, bad); code != 400 {
		t.Fatal("bad scan id accepted")
	}
	bad = scanResult(strings.Repeat("e", 32), false, scanner.Host{IP: "not-an-ip"})
	if code, _ := postScan(t, e, tok, bad); code != 400 {
		t.Fatal("bad host accepted")
	}
	if code, _ := postScan(t, e, "lgc_00000000_"+strings.Repeat("0", 48), scanResult(strings.Repeat("f", 32), false)); code != 401 {
		t.Fatal("bad token accepted")
	}
	// turning scanning off is a new version with null settings
	if code, _ := admin.do("PATCH", path, map[string]any{"scan": nil}); code != 200 {
		t.Fatal("disable")
	}
	if hb := heartbeat(t, e, tok, 1); hb["scan_version"].(float64) != 2 || hb["scan"] != nil {
		t.Fatalf("disable heartbeat: %v", hb)
	}
}

func strOf(v any) string {
	s, _ := v.(string)
	return s
}

func TestOpenAPISpecParses(t *testing.T) {
	var doc map[string]any
	if err := yaml.Unmarshal(openapiSpec, &doc); err != nil {
		t.Fatalf("openapi.yaml: %v", err)
	}
	paths, _ := doc["paths"].(map[string]any)
	for _, p := range []string{"/tenants/{tenant}/scans", "/tenants/{tenant}/assets", "/collectors/scan-results"} {
		if _, ok := paths[p]; !ok {
			t.Errorf("openapi.yaml is missing %s", p)
		}
	}
}

func TestScanRaisesIncidentHostRisk(t *testing.T) {
	e := setup(t)
	e.s.CVE = stubCVE{"cpe:2.3:a:openbsd:openssh:7.4": {
		{ID: "CVE-2023-38408", Summary: "ssh-agent remote code execution.", CVSS: 9.8},
		{ID: "CVE-2021-41617", Summary: "sshd privilege escalation.", CVSS: 7.0, KEV: true},
	}}
	admin := e.login("admin@bh.test")
	_, d := admin.do("POST", "/api/v1/tenants/acme/collectors", map[string]any{"name": "hq"})
	tok := d["token"].(string)

	// an open incident about 10.0.0.5, before anything is known about that host
	_, in, err := e.s.Corr.Handle(context.Background(), detect.Detection{TenantID: "acme", RuleID: "ndr-beacon", RuleName: "Beaconing",
		Title: "10.0.0.5 beaconing to 203.0.113.66", Severity: 4, Source: "ndr", Entities: map[string][]string{"ip": {"10.0.0.5"}},
		GroupKey: "ndr-beacon|10.0.0.5", Time: time.Now().UTC(), Tactics: []string{"command-and-control"}})
	if err != nil || in == nil {
		t.Fatalf("incident: %v", err)
	}
	score0 := in.Score
	get := func() map[string]any {
		_, d := admin.do("GET", "/api/v1/tenants/acme/incidents/"+in.ID, nil)
		return d["incident"].(map[string]any)
	}

	ssh := scanner.Service{Port: 22, Proto: "tcp", Name: "ssh", Product: "OpenSSH", Version: "7.4", CPEs: []string{"cpe:2.3:a:openbsd:openssh:7.4"}}
	id := strings.Repeat("1", 32)
	postScan(t, e, tok, scanResult(id, false, scanner.Host{IP: "10.0.0.5", Hostname: "sw-core", Services: []scanner.Service{ssh}}))
	waitScan(t, admin, id)
	got := get()
	hr, _ := got["host_risk"].([]any)
	if len(hr) != 1 || got["score"].(float64) != float64(score0+20) {
		t.Fatalf("after scan: score %v (was %d), host_risk %v", got["score"], score0, got["host_risk"])
	}
	h := hr[0].(map[string]any)
	if h["kev"].([]any)[0] != "CVE-2021-41617" || h["critical"].(float64) != 1 || !strings.Contains(got["summary"].(string), "known-exploited CVE-2021-41617") {
		t.Fatalf("host risk: %v / %s", h, got["summary"])
	}

	// fixing the known-exploited finding takes its 15 points away again
	_, vd := admin.do("GET", "/api/v1/tenants/acme/vulnerabilities?status=open", nil)
	for _, v := range vd["vulnerabilities"].([]any) {
		m := v.(map[string]any)
		if m["cve"] == "CVE-2021-41617" {
			if code, _ := admin.do("PATCH", "/api/v1/tenants/acme/vulnerabilities/"+m["id"].(string), map[string]any{"status": "fixed"}); code != 200 {
				t.Fatal("fix")
			}
		}
	}
	if got := get(); got["score"].(float64) != float64(score0+6) {
		t.Fatalf("after fix: score %v, want %d", got["score"], score0+6)
	}
}
