package demo

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"time"

	"github.com/bhd-cap/logged/internal/meta"
	"github.com/bhd-cap/logged/internal/scanner"
	"github.com/bhd-cap/logged/internal/vulndb"
)

// CVEStub answers CVE lookups for the demo's fictional devices offline. The
// CVEs themselves are real, so the demo reads like a real network.
type CVEStub struct{}

var demoCVEs = map[string][]vulndb.CVE{
	"cpe:2.3:a:openbsd:openssh:7.4": {
		{ID: "CVE-2023-38408", Summary: "The PKCS#11 feature in ssh-agent in OpenSSH before 9.3p2 has an insufficiently trustworthy search path, leading to remote code execution if an agent is forwarded to an attacker-controlled system.", CVSS: 9.8, EPSS: 0.33},
		{ID: "CVE-2021-41617", Summary: "sshd in OpenSSH 6.2 through 8.x before 8.8, when certain non-default configurations are used, allows privilege escalation.", CVSS: 7.0, EPSS: 0.01},
		{ID: "CVE-2018-15473", Summary: "OpenSSH through 7.7 is prone to a user enumeration vulnerability due to not delaying bailout for an invalid authenticating user.", CVSS: 5.3, EPSS: 0.94},
	},
	"cpe:2.3:a:apache:http_server:2.4.49": {
		{ID: "CVE-2021-42013", Summary: "Path traversal and remote code execution in Apache HTTP Server 2.4.49 and 2.4.50 (incomplete fix of CVE-2021-41773).", CVSS: 9.8, EPSS: 0.97, KEV: true},
		{ID: "CVE-2021-41773", Summary: "A path traversal flaw in Apache HTTP Server 2.4.49 lets an attacker map URLs to files outside the document root.", CVSS: 7.5, EPSS: 0.97, KEV: true},
	},
	"cpe:2.3:a:apache:http_server:2.4.29": {
		{ID: "CVE-2021-44790", Summary: "A crafted request body can cause a buffer overflow in the mod_lua multipart parser of Apache HTTP Server 2.4.51 and earlier.", CVSS: 9.8, EPSS: 0.07},
		{ID: "CVE-2019-0211", Summary: "In Apache HTTP Server 2.4.17 to 2.4.38, code executing in less-privileged child processes can execute arbitrary code with the privileges of the parent process (usually root).", CVSS: 7.8, EPSS: 0.17, KEV: true},
	},
	"cpe:2.3:a:php:php:7.2.24": {
		{ID: "CVE-2019-11043", Summary: "In PHP 7.1.x below 7.1.33, 7.2.x below 7.2.24 and 7.3.x below 7.3.11, certain FPM setups allow remote code execution.", CVSS: 9.8, EPSS: 0.97, KEV: true},
	},
	"cpe:2.3:a:f5:nginx:1.18.0": {
		{ID: "CVE-2021-23017", Summary: "A security issue in the nginx resolver may allow an attacker who can forge UDP packets from the DNS server to overwrite memory.", CVSS: 7.7, EPSS: 0.12},
	},
	"cpe:2.3:a:beasts:vsftpd:3.0.3": {
		{ID: "CVE-2021-30047", Summary: "VSFTPD 3.0.3 allows attackers to cause a denial of service due to limited number of connections allowed.", CVSS: 7.5, EPSS: 0.02},
	},
	"cpe:2.3:a:redis:redis:5.0.7": {
		{ID: "CVE-2021-32626", Summary: "Specially crafted Lua scripts executing in Redis can cause the heap-based Lua stack to be overflowed, potentially leading to remote code execution.", CVSS: 8.8, EPSS: 0.02},
	},
	`cpe:2.3:o:cisco:ios:15.0\(2\)se11`: {
		{ID: "CVE-2018-0171", Summary: "A vulnerability in the Smart Install feature of Cisco IOS Software could allow an unauthenticated, remote attacker to trigger a reload or execute arbitrary code.", CVSS: 9.8, EPSS: 0.97, KEV: true},
	},
	"cpe:2.3:a:oracle:mysql:5.7.33": {
		{ID: "CVE-2021-35604", Summary: "Vulnerability in the MySQL Server product of Oracle MySQL (component: InnoDB). Easily exploitable by a high privileged attacker with network access.", CVSS: 5.5, EPSS: 0.01},
	},
}

// Lookup implements server.CVELookup.
func (CVEStub) Lookup(_ context.Context, cpe string) ([]vulndb.CVE, error) { return demoCVEs[cpe], nil }

func scanID(seed string) string {
	h := sha256.Sum256([]byte(seed))
	return hex.EncodeToString(h[:16])
}

func tcp(port int, name, product, version, banner string, cpes ...string) scanner.Service {
	return scanner.Service{Port: port, Proto: "tcp", Name: name, Product: product, Version: version, Banner: banner, CPEs: cpes}
}

func find(check, title string, sev uint8, port int, evidence, solution string) scanner.Finding {
	return scanner.Finding{Check: check, Title: title, Severity: sev, Port: port, Proto: "tcp", Evidence: evidence, Solution: solution}
}

var (
	telnetFinding = func(port int) scanner.Finding {
		return find("lg-telnet", "Telnet is enabled", scanner.SevMedium, port, "Telnet negotiation on TCP 23", "Disable Telnet and manage the device over SSH.")
	}
	snmpPublic = scanner.Finding{Check: "lg-snmp-default-public", Title: `SNMP answers to the default community "public"`, Severity: scanner.SevHigh, Port: 161, Proto: "udp",
		Evidence: "sysDescr returned", Solution: "Change the community string, restrict SNMP to the monitoring server's address, or move to SNMPv3 with authentication."}
	ciscoSNMP = scanner.Service{Port: 161, Proto: "udp", Name: "snmp", Product: "Cisco IOS", Version: "15.0(2)SE11",
		Banner: "Cisco IOS Software, C2960 Software (C2960-LANBASEK9-M), Version 15.0(2)SE11, RELEASE SOFTWARE (fc3)", CPEs: []string{`cpe:2.3:o:cisco:ios:15.0\(2\)se11`}}
)

// scanHosts is the latest scan per collector; the previous scan (two days
// earlier) also saw the findings in fixedSince, so the demo shows closures.
func scanHosts() map[string][]scanner.Host {
	return map[string][]scanner.Host{
		"rb-collector-hq": {
			{IP: "10.10.0.2", Hostname: "rb-core-sw01", OS: "Cisco IOS Software, C2960 Software (C2960-LANBASEK9-M), Version 15.0(2)SE11",
				Services: []scanner.Service{tcp(22, "ssh", "", "", "SSH-2.0-Cisco-1.25"), ciscoSNMP}, Findings: []scanner.Finding{snmpPublic}},
			{IP: "10.10.1.25", Hostname: "rb-sftp01", OS: "Linux",
				Services: []scanner.Service{tcp(22, "ssh", "OpenSSH", "7.4", "SSH-2.0-OpenSSH_7.4", "cpe:2.3:a:openbsd:openssh:7.4")}},
			{IP: "10.10.1.40", Hostname: "rb-pacs01", OS: "Linux",
				Services: []scanner.Service{tcp(80, "http", "Apache HTTP Server", "2.4.49", "Apache/2.4.49 (Unix)", "cpe:2.3:a:apache:http_server:2.4.49"),
					{Port: 8443, Proto: "tcp", Name: "https", Product: "Apache Tomcat", TLS: &scanner.TLSInfo{Version: "TLS 1.2", Subject: "CN=rb-pacs01.riverbend.local", Issuer: "CN=rb-pacs01.riverbend.local", SelfSigned: true}}},
				Findings: []scanner.Finding{find("lg-tls-expired", "TLS certificate has expired", scanner.SevMedium, 8443, "CN=rb-pacs01.riverbend.local expired 2026-09-30", "Renew the certificate and install it on this service.")}},
			{IP: "10.10.1.60", Hostname: "rb-cache01", OS: "Debian Linux",
				Services: []scanner.Service{tcp(6379, "redis", "Redis", "5.0.7", "Redis/5.0.7", "cpe:2.3:a:redis:redis:5.0.7")},
				Findings: []scanner.Finding{find("lg-redis-noauth", "Redis accepts commands without a password", scanner.SevCritical, 6379, "INFO answered without authentication (redis_version 5.0.7)",
					"Set requirepass (or ACL users), bind Redis to localhost or a private interface, and firewall the port.")}},
			{IP: "10.10.3.15", Hostname: "rb-printer-2f", OS: "Printer",
				Services: []scanner.Service{tcp(23, "telnet", "", "", ""), tcp(80, "http", "", "", "HP HTTP Server; HP LaserJet M507"), tcp(9100, "jetdirect", "", "", ""),
					{Port: 161, Proto: "udp", Name: "snmp", Banner: "HP ETHERNET MULTI-ENVIRONMENT,SN:PHB8K12345"}},
				Findings: []scanner.Finding{telnetFinding(23), snmpPublic}},
		},
		"slg-collector-01": {
			{IP: "10.20.1.30", Hostname: "slg-exch-hybrid.summitlegal.demo", OS: "Windows",
				Services: []scanner.Service{{Port: 443, Proto: "tcp", Name: "https", Product: "Microsoft IIS", Version: "10.0", Banner: "Microsoft-IIS/10.0",
					TLS: &scanner.TLSInfo{Version: "TLS 1.2", Subject: "CN=mail.summitlegal.demo", Issuer: "CN=R11,O=Let's Encrypt", Legacy: []string{"TLS 1.0"}}}, tcp(25, "smtp", "", "", "220 slg-exch-hybrid Microsoft ESMTP MAIL Service ready")},
				Findings: []scanner.Finding{find("lg-tls-legacy", "Server still accepts TLS 1.0", scanner.SevMedium, 443, "Handshake completed with TLS 1.0", "Disable TLS 1.0 and 1.1; require TLS 1.2 or later.")}},
			{IP: "10.20.1.45", Hostname: "slg-docs01", OS: "Ubuntu Linux",
				Services: []scanner.Service{tcp(22, "ssh", "OpenSSH", "7.6p1", "SSH-2.0-OpenSSH_7.6p1 Ubuntu-4ubuntu0.7"),
					tcp(80, "http", "Apache HTTP Server", "2.4.29", "Apache/2.4.29 (Ubuntu) PHP/7.2.24", "cpe:2.3:a:apache:http_server:2.4.29", "cpe:2.3:a:php:php:7.2.24")}},
			{IP: "10.20.1.97", Hostname: "slg-dc01.summitlegal.demo", OS: "Windows",
				Services: []scanner.Service{tcp(53, "dns", "", "", ""), tcp(88, "kerberos", "", "", ""), tcp(135, "msrpc", "", "", ""), tcp(389, "ldap", "", "", ""), tcp(445, "smb", "", "", ""), tcp(3389, "rdp", "", "", "")}},
			{IP: "10.20.2.50", Hostname: "slg-nas01", OS: "Linux",
				Services: []scanner.Service{tcp(21, "ftp", "vsftpd", "3.0.3", "220 (vsFTPd 3.0.3)", "cpe:2.3:a:beasts:vsftpd:3.0.3"), tcp(445, "smb", "", "", ""), tcp(5000, "http", "", "", "nginx")},
				Findings: []scanner.Finding{find("lg-ftp-anonymous", "FTP allows anonymous login", scanner.SevMedium, 21, "USER anonymous accepted: 230 Login successful.",
					"Disable anonymous access unless the server is meant to publish public files, and use SFTP or FTPS.")}},
		},
		"hl-collector-dc": {
			{IP: "10.30.0.1", Hostname: "PA-HARBOR-01", OS: "PAN-OS",
				Services: []scanner.Service{tcp(22, "ssh", "", "", "SSH-2.0-OpenSSH_12.1"), {Port: 443, Proto: "tcp", Name: "https", TLS: &scanner.TLSInfo{Version: "TLS 1.3", Subject: "CN=PA-HARBOR-01"}}}},
			{IP: "10.30.0.20", Hostname: "hl-sw-yard", OS: "Cisco IOS Software, C2960 Software (C2960-LANBASEK9-M), Version 15.0(2)SE11",
				Services: []scanner.Service{tcp(23, "telnet", "", "", ""), ciscoSNMP},
				Findings: []scanner.Finding{telnetFinding(23), {Check: "lg-snmp-default-private", Title: `SNMP answers to the default community "private"`, Severity: scanner.SevCritical, Port: 161, Proto: "udp",
					Evidence: "sysDescr returned for community private", Solution: `"private" is commonly read-write: anyone on the network may be able to reconfigure the device. Change the community string or move to SNMPv3.`}}},
			{IP: "10.30.1.50", Hostname: "hl-wms-db", OS: "Windows",
				Services: []scanner.Service{tcp(3306, "mysql", "MySQL", "5.7.33", "5.7.33-log", "cpe:2.3:a:oracle:mysql:5.7.33"), tcp(3389, "rdp", "", "", "")}},
			{IP: "10.30.1.70", Hostname: "hl-build01", OS: "Ubuntu Linux",
				Services: []scanner.Service{tcp(22, "ssh", "OpenSSH", "8.9p1", "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.10"), tcp(2375, "docker", "Docker Engine API", "24.0.7", "")},
				Findings: []scanner.Finding{find("lg-docker-api-noauth", "Docker Engine API is open without TLS client authentication", scanner.SevCritical, 2375, "GET /version answered (Docker 24.0.7)",
					"Anyone who can reach this port can run containers as root on the host. Bind dockerd to the local socket or require TLS client certificates (--tlsverify).")}},
			{IP: "10.30.2.10", Hostname: "hl-cam-nvr", OS: "Linux",
				Services: []scanner.Service{tcp(80, "http", "nginx", "1.18.0", "nginx/1.18.0", "cpe:2.3:a:f5:nginx:1.18.0", "cpe:2.3:a:nginx:nginx:1.18.0"), tcp(554, "rtsp", "", "", ""), tcp(5900, "vnc", "", "", "RFB 003.008")},
				Findings: []scanner.Finding{find("lg-vnc-noauth", "VNC server allows connections without a password", scanner.SevCritical, 5900, "RFB 003.008 offers security type None",
					"Require VNC authentication, or disable VNC and use an authenticated remote-access tool.")}},
		},
	}
}

var scanTargets = map[string][]string{"rb-collector-hq": {"10.10.0.0/22"}, "slg-collector-01": {"10.20.0.0/22"}, "hl-collector-dc": {"10.30.0.0/22"}}

// SeedScans gives three collectors scan settings and two scans each (two days
// apart, the first with an extra finding that the second no longer sees).
func SeedScans(ctx context.Context, m *meta.Meta, ingest func(context.Context, *meta.Collector, *scanner.Result) error) error {
	cs, err := m.ListCollectors(ctx, meta.AllScope)
	if err != nil {
		return err
	}
	now := time.Now().UTC()
	hosts := scanHosts()
	for i := range cs {
		c := &cs[i]
		hs, ok := hosts[c.Name]
		if !ok {
			continue
		}
		set := scanner.Settings{Enabled: true, Targets: scanTargets[c.Name], Ports: "common", Interval: "24h", Window: "01:00-05:00"}
		c.Scan, c.ScanVersion = &set, 1
		var last *scanner.Result
		for n, at := range []time.Time{now.Add(-50 * time.Hour), now.Add(-2 * time.Hour)} {
			cur := append([]scanner.Host(nil), hs...)
			if n == 0 { // the older scan saw one more issue on a TLS service, since fixed
				for hi, h := range cur {
					for _, sv := range h.Services {
						if sv.TLS != nil {
							h.Findings = append(append([]scanner.Finding(nil), h.Findings...), find("lg-tls-expiring", "TLS certificate expires within 14 days", scanner.SevLow, sv.Port,
								"Certificate expired in 6 days at the time of this scan", "Renew the certificate before it expires."))
							cur[hi] = h
							break
						}
					}
					if len(cur[hi].Findings) != len(hs[hi].Findings) {
						break
					}
				}
			}
			res := &scanner.Result{ScanID: scanID(c.Name + at.Format(time.DateOnly)), Engine: scanner.EngineVersion, Started: at.Add(-23 * time.Minute), Finished: at,
				Targets: set.Targets, Ports: 85, HostsScanned: 1020, HostsUp: len(cur), Requested: "scheduled", Hosts: cur}
			if err := ingest(ctx, c, res); err != nil {
				return err
			}
			last = res
		}
		findings := 0
		for _, h := range last.Hosts {
			findings += len(h.Findings)
		}
		c.Stats.Scan = &scanner.Status{Version: 1, Enabled: true, LastStarted: last.Started, LastFinished: last.Finished, LastScanID: last.ScanID,
			LastHostsUp: last.HostsUp, LastFindings: findings, NextRun: set.NextRun(last.Started, now)}
		if err := m.PutCollector(ctx, c); err != nil {
			return err
		}
	}
	return nil
}
