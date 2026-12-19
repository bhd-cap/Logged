package scanner

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// --- settings

func TestSettingsValidation(t *testing.T) {
	ok := []Settings{
		{Enabled: true, Targets: []string{"10.0.0.0/24"}},
		{Enabled: true, Targets: []string{"192.168.1.10-192.168.1.40", "172.16.5.9"}, Window: "22:00-04:00", Interval: "7d"},
		{Enabled: true, Targets: []string{"203.0.113.5"}, AllowPublic: true},
		{Enabled: true, Targets: []string{"10.0.0.10-50"}, Ports: "22,80,8000-8010"},
		{Enabled: false},
	}
	for i, s := range ok {
		if err := s.Validate(); err != nil {
			t.Errorf("ok[%d]: %v", i, err)
		}
	}
	bad := map[string]Settings{
		"public":         {Enabled: true, Targets: []string{"8.8.8.0/24"}},
		"cross public":   {Enabled: true, Targets: []string{"10.0.0.1-192.168.0.1"}},
		"too many hosts": {Enabled: true, Targets: []string{"10.0.0.0/16"}},
		"no targets":     {Enabled: true},
		"bad cidr":       {Enabled: true, Targets: []string{"10.0.0.0/33"}},
		"bad window":     {Enabled: true, Targets: []string{"10.0.0.1"}, Window: "late"},
		"short interval": {Enabled: true, Targets: []string{"10.0.0.1"}, Interval: "10m"},
		"bad ports":      {Enabled: true, Targets: []string{"10.0.0.1"}, Ports: "0-70000"},
		"rate":           {Enabled: true, Targets: []string{"10.0.0.1"}, Rate: 100000},
	}
	for name, s := range bad {
		if err := s.Validate(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestHostsExpansion(t *testing.T) {
	s := Settings{Targets: []string{"10.0.0.0/29", "10.0.0.20-22"}, Exclude: []string{"10.0.0.3", "10.0.0.21"}}
	hs, err := s.Hosts()
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, h := range hs {
		got = append(got, h.String())
	}
	want := "10.0.0.1 10.0.0.2 10.0.0.4 10.0.0.5 10.0.0.6 10.0.0.20 10.0.0.22" // network/broadcast skipped, exclusions removed
	if strings.Join(got, " ") != want {
		t.Fatalf("got %v", got)
	}
}

func TestWindow(t *testing.T) {
	s := Settings{Window: "22:00-04:00"}
	at := func(h, m int) time.Time { return time.Date(2026, 1, 1, h, m, 0, 0, time.Local) }
	if !s.InWindow(at(23, 0)) || !s.InWindow(at(3, 59)) || s.InWindow(at(4, 0)) || s.InWindow(at(12, 0)) {
		t.Fatal("wrapping window wrong")
	}
	if !(Settings{}).InWindow(at(12, 0)) {
		t.Fatal("empty window should always be open")
	}
}

func TestFingerprints(t *testing.T) {
	sc := &Scanner{}
	cases := []struct {
		name, text, product, version string
		cpes                         []string
	}{
		{"ssh", "SSH-2.0-OpenSSH_8.2p1 Ubuntu-4ubuntu0.5", "OpenSSH", "8.2p1", []string{"cpe:2.3:a:openbsd:openssh:8.2:p1"}},
		{"http", "Apache/2.4.29 (Ubuntu) OpenSSL/1.0.2k PHP/7.2.24", "Apache HTTP Server", "2.4.29",
			[]string{"cpe:2.3:a:apache:http_server:2.4.29", "cpe:2.3:a:openssl:openssl:1.0.2k", "cpe:2.3:a:php:php:7.2.24"}},
		{"http", "nginx/1.18.0", "nginx", "1.18.0", []string{"cpe:2.3:a:f5:nginx:1.18.0", "cpe:2.3:a:nginx:nginx:1.18.0"}},
		{"snmp", "Cisco IOS Software, C2960 Software (C2960-LANBASEK9-M), Version 15.0(2)SE11, RELEASE SOFTWARE (fc3)", "Cisco IOS", "15.0(2)SE11",
			[]string{`cpe:2.3:o:cisco:ios:15.0\(2\)se11`}},
		{"mysql", "5.5.5-10.3.27-MariaDB-0+deb10u1", "MariaDB", "10.3.27", []string{"cpe:2.3:a:mariadb:mariadb:10.3.27"}},
		{"mysql", "8.0.28", "MySQL", "8.0.28", []string{"cpe:2.3:a:oracle:mysql:8.0.28"}},
		{"http", "Microsoft-HTTPAPI/2.0", "", "", nil},
		{"http", "8.0.28", "", "", nil}, // a bare version means nothing outside a MySQL greeting
	}
	for _, c := range cases {
		svc := Service{Name: c.name}
		sc.applyFingerprint(&svc, c.text)
		if svc.Product != c.product || svc.Version != c.version || strings.Join(svc.CPEs, " ") != strings.Join(c.cpes, " ") {
			t.Errorf("%q: got %q %q %v", c.text, svc.Product, svc.Version, svc.CPEs)
		}
	}
}

// --- live scan against local fakes

type fakeServices struct {
	ports map[string]int
	snmp  int
}

func listen(t *testing.T, handle func(net.Conn)) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); handle(c) }()
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port
}

func selfSignedCert(t *testing.T, notAfter time.Time) tls.Certificate {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: "printer.example.internal"},
		NotBefore: notAfter.Add(-365 * 24 * time.Hour), NotAfter: notAfter, DNSNames: []string{"printer.example.internal"},
		KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

func startFakes(t *testing.T) fakeServices {
	f := fakeServices{ports: map[string]int{}}
	f.ports["ssh"] = listen(t, func(c net.Conn) { io.WriteString(c, "SSH-2.0-OpenSSH_7.4\r\n"); time.Sleep(200 * time.Millisecond) })
	f.ports["http"] = listen(t, func(c net.Conn) {
		req, err := http.ReadRequest(bufio.NewReader(c))
		if err != nil {
			return
		}
		_ = req
		body := "<html><head><title>Intranet  portal</title></head></html>"
		fmt.Fprintf(c, "HTTP/1.1 200 OK\r\nServer: Apache/2.4.29 (Ubuntu)\r\nX-Powered-By: PHP/7.2.24\r\nContent-Length: %d\r\n\r\n%s", len(body), body)
	})
	// HTTPS with an expired self-signed certificate that still accepts TLS 1.0
	cert := selfSignedCert(t, time.Now().Add(-48*time.Hour))
	tlsCfg := &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS10}
	f.ports["https"] = listen(t, func(c net.Conn) {
		buf := bufio.NewReader(c)
		first, err := buf.Peek(1)
		if err != nil {
			return
		}
		if first[0] != 0x16 { // plaintext request on the TLS port
			io.WriteString(c, "HTTP/1.0 400 Bad Request\r\n\r\nClient sent an HTTP request to an HTTPS server.\n")
			return
		}
		tc := tls.Server(&peekConn{Conn: c, r: buf}, tlsCfg)
		if err := tc.Handshake(); err != nil {
			return
		}
		if _, err := http.ReadRequest(bufio.NewReader(tc)); err != nil {
			return
		}
		io.WriteString(tc, "HTTP/1.1 200 OK\r\nServer: nginx/1.18.0\r\nContent-Length: 0\r\n\r\n")
	})
	f.ports["redis"] = listen(t, func(c net.Conn) {
		line, _ := bufio.NewReader(c).ReadString('\n')
		if strings.HasPrefix(line, "INFO") {
			s := "# Server\r\nredis_version:5.0.7\r\nredis_mode:standalone\r\n"
			fmt.Fprintf(c, "$%d\r\n%s\r\n", len(s), s)
		}
	})
	f.ports["vnc"] = listen(t, func(c net.Conn) {
		io.WriteString(c, "RFB 003.008\n")
		b := make([]byte, 12)
		if _, err := io.ReadFull(c, b); err != nil {
			return
		}
		c.Write([]byte{1, 1}) // one security type: None
	})
	f.ports["ftp"] = listen(t, func(c net.Conn) {
		io.WriteString(c, "220 (vsFTPd 3.0.3)\r\n")
		r := bufio.NewReader(c)
		for {
			line, err := r.ReadString('\n')
			if err != nil {
				return
			}
			switch {
			case strings.HasPrefix(line, "USER"):
				io.WriteString(c, "331 Please specify the password.\r\n")
			case strings.HasPrefix(line, "PASS"):
				io.WriteString(c, "230 Login successful.\r\n")
			case strings.HasPrefix(line, "QUIT"):
				io.WriteString(c, "221 Goodbye.\r\n")
				return
			}
		}
	})
	f.ports["mysql"] = listen(t, func(c net.Conn) {
		v := "5.7.33-0ubuntu0.18.04.1"
		payload := append([]byte{0x0a}, append([]byte(v), 0, 1, 0, 0, 0)...)
		c.Write(append([]byte{byte(len(payload)), 0, 0, 0}, payload...))
		time.Sleep(200 * time.Millisecond)
	})
	f.ports["telnet"] = listen(t, func(c net.Conn) {
		c.Write([]byte{0xff, 0xfd, 0x18, 0xff, 0xfd, 0x20})
		time.Sleep(200 * time.Millisecond)
	})

	// SNMP: answers sysDescr for community "public" only
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	f.snmp = pc.LocalAddr().(*net.UDPAddr).Port
	go func() {
		buf := make([]byte, 2048)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			req := buf[:n]
			community, id, ok := parseGetRequest(req)
			if !ok || community != "public" {
				continue
			}
			descr := "Cisco IOS Software, C2960 Software (C2960-LANBASEK9-M), Version 15.0(2)SE11, RELEASE SOFTWARE (fc3)"
			vb := tlv(0x30, cat(tlv(0x06, oidSysDescr), tlv(0x04, []byte(descr))))
			pdu := tlv(0xa2, cat(berInt(id), berInt(0), berInt(0), tlv(0x30, vb)))
			pc.WriteTo(tlv(0x30, cat(berInt(1), tlv(0x04, []byte(community)), pdu)), addr)
		}
	}()
	return f
}

type peekConn struct {
	net.Conn
	r *bufio.Reader
}

func (p *peekConn) Read(b []byte) (int, error) { return p.r.Read(b) }

func parseGetRequest(b []byte) (string, int64, bool) {
	r := &berReader{b}
	_, msg, err := r.next()
	if err != nil {
		return "", 0, false
	}
	m := &berReader{msg}
	m.next()
	_, comm, err := m.next()
	if err != nil {
		return "", 0, false
	}
	_, pdu, err := m.next()
	if err != nil {
		return "", 0, false
	}
	_, id, err := (&berReader{pdu}).next()
	if err != nil {
		return "", 0, false
	}
	return string(comm), berToInt(id), true
}

func TestScanFindsServicesAndIssues(t *testing.T) {
	f := startFakes(t)
	specialPorts[f.ports["redis"]] = "redis"
	t.Cleanup(func() { delete(specialPorts, f.ports["redis"]) })
	var ports []string
	for _, p := range f.ports {
		ports = append(ports, strconv.Itoa(p))
	}
	sc, err := New(Settings{Enabled: true, Targets: []string{"127.0.0.1"}, Ports: strings.Join(ports, ","), Rate: 500, TimeoutMS: 800})
	if err != nil {
		t.Fatal(err)
	}
	sc.SNMPPort, sc.Resolve = f.snmp, false
	var phases []string
	sc.OnProgress = func(p Progress) {
		if len(phases) == 0 || phases[len(phases)-1] != p.Phase {
			phases = append(phases, p.Phase)
		}
	}
	res, err := sc.Run(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if res.HostsUp != 1 || len(res.Hosts) != 1 || res.Partial {
		t.Fatalf("hosts: %+v", res)
	}
	h := res.Hosts[0]
	svc := map[string]Service{}
	for _, s := range h.Services {
		svc[s.Name] = s
	}
	check := func(name, product string, cpe string) {
		t.Helper()
		s, ok := svc[name]
		if !ok {
			t.Fatalf("no %s service in %+v", name, h.Services)
		}
		if product != "" && s.Product != product {
			t.Errorf("%s product = %q", name, s.Product)
		}
		if cpe != "" && !contains(s.CPEs, cpe) {
			t.Errorf("%s CPEs %v missing %s", name, s.CPEs, cpe)
		}
	}
	check("ssh", "OpenSSH", "cpe:2.3:a:openbsd:openssh:7.4")
	check("http", "Apache HTTP Server", "cpe:2.3:a:php:php:7.2.24")
	check("https", "nginx", "cpe:2.3:a:f5:nginx:1.18.0")
	check("redis", "Redis", "cpe:2.3:a:redis:redis:5.0.7")
	check("vnc", "", "")
	check("ftp", "vsftpd", "cpe:2.3:a:beasts:vsftpd:3.0.3")
	check("mysql", "MySQL", "cpe:2.3:a:oracle:mysql:5.7.33")
	check("telnet", "", "")
	check("snmp", "Cisco IOS", `cpe:2.3:o:cisco:ios:15.0\(2\)se11`)
	if svc["http"].HTTP == nil || svc["http"].HTTP.Title != "Intranet portal" {
		t.Errorf("http title: %+v", svc["http"].HTTP)
	}
	if tl := svc["https"].TLS; tl == nil || !tl.SelfSigned || len(tl.Legacy) == 0 {
		t.Errorf("tls info: %+v", tl)
	}
	got := map[string]uint8{}
	for _, fd := range h.Findings {
		got[fd.Check] = fd.Severity
	}
	for check, sev := range map[string]uint8{"lg-redis-noauth": SevCritical, "lg-vnc-noauth": SevCritical, "lg-ftp-anonymous": SevMedium,
		"lg-telnet": SevMedium, "lg-tls-expired": SevMedium, "lg-tls-legacy": SevMedium, "lg-snmp-default-public": SevHigh} {
		if got[check] != sev {
			t.Errorf("finding %s: severity %d (all: %v)", check, got[check], got)
		}
	}
	if _, ok := got["lg-snmp-default-private"]; ok {
		t.Error("private community was not accepted by the fake")
	}
	if _, ok := got["lg-tls-selfsigned-public"]; ok {
		t.Error("self-signed is only reported for internet-facing services")
	}
	if !strings.Contains(h.OS, "Cisco IOS") {
		t.Errorf("os: %q", h.OS)
	}
	if strings.Join(phases, ",") != "ports,services" {
		t.Errorf("phases %v", phases)
	}
}

func TestScanCancelledIsPartial(t *testing.T) {
	sc, err := New(Settings{Enabled: true, Targets: []string{"127.0.0.1"}, Ports: "1-2000", Rate: 50})
	if err != nil {
		t.Fatal(err)
	}
	sc.Resolve = false
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	res, err := sc.Run(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !res.Partial || res.Error == "" {
		t.Fatalf("want partial result, got %+v", res)
	}
}

func TestNucleiRunner(t *testing.T) {
	dir := t.TempDir()
	script := filepath.Join(dir, "nuclei")
	out := `{"template-id":"CVE-2021-41773","info":{"name":"Apache 2.4.49 path traversal","severity":"critical","remediation":"Upgrade Apache","classification":{"cve-id":["cve-2021-41773"]}},"host":"http://10.0.0.5:8080","matched-at":"http://10.0.0.5:8080/cgi-bin/.%2e/etc/passwd","ip":"10.0.0.5","port":"8080"}`
	// the fake checks that dangerous template tags are excluded
	body := "#!/bin/sh\ncase \"$*\" in *dos*default-login*) ;; *) echo 'missing -etags' >&2; exit 2;; esac\necho '" + out + "'\n"
	if err := os.WriteFile(script, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
	res := &Result{Hosts: []Host{{IP: "10.0.0.5", Services: []Service{{Port: 8080, Proto: "tcp", Name: "http"}}}}}
	if err := runNuclei(context.Background(), NucleiConfig{Enabled: true, Path: script}, 100, res); err != nil {
		t.Fatal(err)
	}
	fs := res.Hosts[0].Findings
	if len(fs) != 1 || fs[0].Check != "nuclei:CVE-2021-41773" || fs[0].Severity != SevCritical || fs[0].Port != 8080 || fs[0].CVEs[0] != "CVE-2021-41773" {
		t.Fatalf("findings: %+v", fs)
	}
	if err := runNuclei(context.Background(), NucleiConfig{Enabled: true, Path: filepath.Join(dir, "missing")}, 100, res); err == nil {
		t.Fatal("missing binary should be an error")
	}
}

func contains(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}
