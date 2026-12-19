package scanner

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const userAgent = "Logged-Scanner/1.0 (authorized vulnerability scan)"

var tlsPorts = map[int]bool{443: true, 465: true, 636: true, 853: true, 990: true, 993: true, 995: true, 2083: true, 2376: true,
	3269: true, 4443: true, 5986: true, 6443: true, 7443: true, 8443: true, 8834: true, 9443: true, 10250: true, 10443: true,
	16993: true, 55443: true}

// TLS ports that carry something other than HTTP.
var tlsNonHTTP = map[int]string{465: "smtps", 636: "ldaps", 853: "dns-over-tls", 990: "ftps", 993: "imaps", 995: "pop3s", 3269: "ldaps"}

// Ports where the client speaks first with HTTP (no banner to wait for).
var httpPorts = map[int]bool{80: true, 81: true, 82: true, 83: true, 84: true, 85: true, 2375: true, 3000: true, 3128: true, 5000: true,
	5601: true, 7001: true, 7080: true, 8000: true, 8001: true, 8008: true, 8080: true, 8081: true, 8082: true, 8088: true, 8090: true,
	8180: true, 8888: true, 9000: true, 9090: true, 9200: true, 10000: true, 15672: true}

// specialPorts select a protocol-specific probe (tests point these at fakes).
var specialPorts = map[int]string{6379: "redis", 11211: "memcached"}

// wantsTLS: a plaintext request answered with "400 … use HTTPS".
func wantsTLS(hi *HTTPInfo, body []byte) bool {
	if hi == nil || hi.Status != 400 {
		return false
	}
	b := bytes.ToLower(body)
	return bytes.Contains(b, []byte("https")) || bytes.Contains(b, []byte("ssl")) || bytes.Contains(b, []byte("tls"))
}

var portNames = map[int]string{
	21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns", 88: "kerberos", 110: "pop3", 111: "rpcbind", 135: "msrpc",
	139: "netbios-ssn", 143: "imap", 389: "ldap", 445: "smb", 514: "syslog", 515: "lpd", 548: "afp", 587: "smtp", 623: "ipmi",
	631: "ipp", 873: "rsync", 902: "vmware-auth", 1433: "mssql", 1521: "oracle", 1723: "pptp", 1883: "mqtt", 2049: "nfs",
	2181: "zookeeper", 3268: "ldap-gc", 3306: "mysql", 3389: "rdp", 5060: "sip", 5432: "postgresql", 5672: "amqp",
	5900: "vnc", 5901: "vnc", 5985: "winrm", 6379: "redis", 9100: "jetdirect", 11211: "memcached", 27017: "mongodb",
}

func (sc *Scanner) dial(ctx context.Context, ip string, port int) (net.Conn, error) {
	if !sc.wait(ctx) {
		return nil, ctx.Err()
	}
	d := net.Dialer{Timeout: sc.S.Timeout()}
	return d.DialContext(ctx, "tcp", net.JoinHostPort(ip, strconv.Itoa(port)))
}

// identify works out what is listening on ip:port and runs the checks that apply.
func (sc *Scanner) identify(ctx context.Context, ip string, port int, public bool) (Service, []Finding) {
	svc := Service{Port: port, Proto: "tcp", Name: portNames[port]}
	var fs []Finding
	to := sc.S.Timeout()

	switch specialPorts[port] {
	case "redis":
		if v, ok := sc.redis(ctx, ip, port); ok {
			svc.Name, svc.Product, svc.Version = "redis", "Redis", v
			fs = append(fs, Finding{Check: "lg-redis-noauth", Title: "Redis accepts commands without a password", Severity: SevCritical,
				Port: port, Proto: "tcp", Evidence: "INFO answered without authentication (redis_version " + v + ")",
				Solution: "Set requirepass (or ACL users), bind Redis to localhost or a private interface, and firewall the port."})
			sc.applyFingerprint(&svc, "Redis/"+v)
			return svc, fs
		}
	case "memcached":
		if v, ok := sc.memcached(ctx, ip, port); ok {
			svc.Name, svc.Product, svc.Version = "memcached", "Memcached", v
			fs = append(fs, Finding{Check: "lg-memcached-noauth", Title: "Memcached is open without authentication", Severity: SevMedium,
				Port: port, Proto: "tcp", Evidence: "stats answered (version " + v + ")",
				Solution: "Bind memcached to localhost (-l 127.0.0.1), disable UDP (-U 0), or enable SASL."})
			sc.applyFingerprint(&svc, "memcached/"+v)
			return svc, fs
		}
	}

	if tlsPorts[port] {
		ti, conn, err := sc.tlsHandshake(ctx, ip, port, false)
		if err == nil {
			svc.TLS = ti
			fs = append(fs, tlsFindings(ti, port, public, sc.now())...)
			fs = append(fs, sc.legacyFinding(ctx, ip, port, ti)...)
			if name, ok := tlsNonHTTP[port]; ok {
				svc.Name = name
				if b := readBanner(conn, to); b != "" {
					svc.Banner = b
					sc.applyFingerprint(&svc, b)
				}
				conn.Close()
				return svc, fs
			}
			svc.Name = "https"
			if hi, body, err := httpOverConn(conn, ip, port, to); err == nil {
				svc.HTTP = hi
				sc.applyHTTP(&svc, body)
				fs = append(fs, sc.httpChecks(ctx, ip, port, &svc, body)...)
			}
			conn.Close()
			return svc, fs
		}
	}

	// plaintext: HTTP ports get a request straight away, others a chance to speak first
	if httpPorts[port] {
		if conn, err := sc.dial(ctx, ip, port); err == nil {
			hi, body, err := httpOverConn(conn, ip, port, to)
			conn.Close()
			if err == nil {
				svc.Name, svc.HTTP = "http", hi
				sc.applyHTTP(&svc, body)
				fs = append(fs, sc.httpChecks(ctx, ip, port, &svc, body)...)
				return svc, fs
			}
		}
	}
	conn, err := sc.dial(ctx, ip, port)
	if err != nil {
		return svc, fs
	}
	raw := readRaw(conn, min(to, 2*time.Second))
	if len(raw) == 0 {
		// silent service: try HTTP, then TLS
		hi, body, err := httpOverConn(conn, ip, port, to)
		conn.Close()
		if err == nil && !wantsTLS(hi, body) {
			svc.Name, svc.HTTP = "http", hi
			sc.applyHTTP(&svc, body)
			fs = append(fs, sc.httpChecks(ctx, ip, port, &svc, body)...)
			return svc, fs
		}
		if !tlsPorts[port] {
			if ti, c2, err := sc.tlsHandshake(ctx, ip, port, false); err == nil {
				svc.TLS = ti
				fs = append(fs, tlsFindings(ti, port, public, sc.now())...)
				fs = append(fs, sc.legacyFinding(ctx, ip, port, ti)...)
				if hi, body, err := httpOverConn(c2, ip, port, to); err == nil {
					svc.Name, svc.HTTP = "https", hi
					sc.applyHTTP(&svc, body)
					fs = append(fs, sc.httpChecks(ctx, ip, port, &svc, body)...)
				} else if svc.Name == "" {
					svc.Name = "tls"
				}
				c2.Close()
			}
		}
		return svc, fs
	}
	defer conn.Close()
	banner := printable(raw)
	svc.Banner = truncate(banner, 512)
	switch {
	case strings.HasPrefix(banner, "SSH-"):
		svc.Name = "ssh"
	case raw[0] == 0xff: // telnet IAC negotiation
		svc.Name = "telnet"
	case strings.HasPrefix(banner, "RFB "):
		svc.Name = "vnc"
		if f, ok := vncNoAuth(conn, raw, to, port); ok {
			fs = append(fs, f)
		}
	case strings.HasPrefix(banner, "+OK"):
		svc.Name = "pop3"
	case strings.HasPrefix(banner, "* OK"):
		svc.Name = "imap"
	case strings.HasPrefix(banner, "220"):
		lb := strings.ToLower(banner)
		if port == 21 || strings.Contains(lb, "ftp") {
			svc.Name = "ftp"
			if ev, ok := ftpAnonymous(conn, to); ok {
				fs = append(fs, Finding{Check: "lg-ftp-anonymous", Title: "FTP allows anonymous login", Severity: SevMedium, Port: port, Proto: "tcp",
					Evidence: ev, Solution: "Disable anonymous access unless the server is meant to publish public files, and use SFTP or FTPS."})
			}
		} else {
			svc.Name = "smtp"
		}
	default:
		if v, ok := mysqlVersion(raw); ok {
			svc.Name = "mysql"
			banner = v
			svc.Banner = v
		}
	}
	if svc.Name == "telnet" || port == 23 && svc.Name == "" {
		svc.Name = "telnet"
		fs = append(fs, Finding{Check: "lg-telnet", Title: "Telnet is enabled", Severity: SevMedium, Port: port, Proto: "tcp",
			Evidence: "Telnet negotiation on TCP " + strconv.Itoa(port), Solution: "Disable Telnet and manage the device over SSH."})
	}
	sc.applyFingerprint(&svc, banner)
	return svc, fs
}

func readRaw(c net.Conn, wait time.Duration) []byte {
	_ = c.SetReadDeadline(time.Now().Add(wait))
	buf := make([]byte, 1024)
	n, _ := c.Read(buf)
	return buf[:n]
}

func readBanner(c net.Conn, wait time.Duration) string {
	return truncate(printable(readRaw(c, min(wait, 2*time.Second))), 512)
}

func printable(b []byte) string {
	var sb strings.Builder
	for _, r := range string(b) {
		switch {
		case r == '\n' || r == '\r' || r == '\t':
			sb.WriteRune(r)
		case r >= 32 && r < 127:
			sb.WriteRune(r)
		}
	}
	return strings.TrimSpace(sb.String())
}

// --- HTTP

var titleRe = regexp.MustCompile(`(?is)<title[^>]*>(.*?)</title>`)

func httpOverConn(c net.Conn, ip string, port int, to time.Duration) (*HTTPInfo, []byte, error) {
	resp, body, err := httpGet(c, ip, port, "/", to)
	if err != nil {
		return nil, nil, err
	}
	hi := &HTTPInfo{Status: resp.StatusCode, Server: truncate(resp.Header.Get("Server"), 200), PoweredBy: truncate(resp.Header.Get("X-Powered-By"), 200)}
	if m := titleRe.FindSubmatch(body); m != nil {
		hi.Title = truncate(strings.Join(strings.Fields(string(m[1])), " "), 200)
	}
	return hi, body, nil
}

func httpGet(c net.Conn, ip string, port int, path string, to time.Duration) (*http.Response, []byte, error) {
	_ = c.SetDeadline(time.Now().Add(to + 2*time.Second))
	host := ip
	if strings.Contains(ip, ":") {
		host = "[" + ip + "]"
	}
	if port != 80 && port != 443 {
		host += ":" + strconv.Itoa(port)
	}
	req := "GET " + path + " HTTP/1.1\r\nHost: " + host + "\r\nUser-Agent: " + userAgent + "\r\nAccept: */*\r\nConnection: close\r\n\r\n"
	if _, err := io.WriteString(c, req); err != nil {
		return nil, nil, err
	}
	resp, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		return nil, nil, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	return resp, body, nil
}

func (sc *Scanner) applyHTTP(svc *Service, body []byte) {
	if svc.HTTP == nil {
		return
	}
	sc.applyFingerprint(svc, strings.TrimSpace(svc.HTTP.Server+" "+svc.HTTP.PoweredBy))
	if svc.Banner == "" {
		svc.Banner = strings.TrimSpace(svc.HTTP.Server + " " + svc.HTTP.PoweredBy)
	}
	_ = body
}

// httpChecks: read-only API probes for services that are dangerous when open.
func (sc *Scanner) httpChecks(ctx context.Context, ip string, port int, svc *Service, body []byte) []Finding {
	var fs []Finding
	switch {
	case bytes.Contains(body, []byte(`"tagline"`)) && bytes.Contains(body, []byte("You Know, for Search")):
		var es struct {
			Version struct {
				Number string `json:"number"`
			} `json:"version"`
			ClusterName string `json:"cluster_name"`
		}
		if json.Unmarshal(body, &es) == nil {
			svc.Name, svc.Product, svc.Version = "elasticsearch", "Elasticsearch", es.Version.Number
			sc.addCPE(svc, "elastic", "elasticsearch", es.Version.Number)
			fs = append(fs, Finding{Check: "lg-elasticsearch-noauth", Title: "Elasticsearch is readable without authentication", Severity: SevHigh,
				Port: port, Proto: "tcp", Evidence: fmt.Sprintf("GET / returned cluster %q, version %s", es.ClusterName, es.Version.Number),
				Solution: "Enable Elasticsearch security (xpack.security.enabled), require authentication and restrict the port."})
		}
	case port == 2375 || port == 2376:
		conn, err := sc.dial(ctx, ip, port)
		if err != nil {
			break
		}
		defer conn.Close()
		resp, b, err := httpGet(conn, ip, port, "/version", sc.S.Timeout())
		if err == nil && resp.StatusCode == 200 && bytes.Contains(b, []byte(`"ApiVersion"`)) {
			var v struct{ Version string }
			_ = json.Unmarshal(b, &v)
			svc.Name, svc.Product, svc.Version = "docker", "Docker Engine API", v.Version
			fs = append(fs, Finding{Check: "lg-docker-api-noauth", Title: "Docker Engine API is open without TLS client authentication", Severity: SevCritical,
				Port: port, Proto: "tcp", Evidence: "GET /version answered (Docker " + v.Version + ")",
				Solution: "Anyone who can reach this port can run containers as root on the host. Bind dockerd to the local socket or require TLS client certificates (--tlsverify)."})
		}
	}
	return fs
}

// --- TLS

var allSuites = func() []uint16 {
	var ids []uint16
	for _, s := range tls.CipherSuites() {
		ids = append(ids, s.ID)
	}
	for _, s := range tls.InsecureCipherSuites() {
		ids = append(ids, s.ID)
	}
	return ids
}()

func (sc *Scanner) tlsHandshake(ctx context.Context, ip string, port int, legacyOnly bool) (*TLSInfo, *tls.Conn, error) {
	raw, err := sc.dial(ctx, ip, port)
	if err != nil {
		return nil, nil, err
	}
	cfg := &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS10, CipherSuites: allSuites} //nolint:gosec // inspection, not trust
	if legacyOnly {
		cfg.MaxVersion = tls.VersionTLS11
	}
	c := tls.Client(raw, cfg)
	hctx, cancel := context.WithTimeout(ctx, sc.S.Timeout()+2*time.Second)
	defer cancel()
	if err := c.HandshakeContext(hctx); err != nil {
		raw.Close()
		return nil, nil, err
	}
	st := c.ConnectionState()
	ti := &TLSInfo{Version: tls.VersionName(st.Version)}
	if len(st.PeerCertificates) > 0 {
		cert := st.PeerCertificates[0]
		ti.Subject = truncate(cert.Subject.String(), 300)
		ti.Issuer = truncate(cert.Issuer.String(), 300)
		ti.NotAfter = cert.NotAfter.UTC()
		if len(cert.DNSNames) > 0 {
			ti.DNSNames = cert.DNSNames[:min(len(cert.DNSNames), 10)]
		}
		ti.SelfSigned = isSelfSigned(cert)
		if k, ok := cert.PublicKey.(*rsa.PublicKey); ok && k.N.BitLen() < 2048 {
			ti.Subject += fmt.Sprintf(" [RSA-%d]", k.N.BitLen())
		}
	}
	return ti, c, nil
}

func (sc *Scanner) legacyTLS(ctx context.Context, ip string, port int) []string {
	_, c, err := sc.tlsHandshake(ctx, ip, port, true)
	if err != nil {
		return nil
	}
	defer c.Close()
	return []string{tls.VersionName(c.ConnectionState().Version)}
}

func (sc *Scanner) legacyFinding(ctx context.Context, ip string, port int, ti *TLSInfo) []Finding {
	legacy := sc.legacyTLS(ctx, ip, port)
	if len(legacy) == 0 {
		return nil
	}
	ti.Legacy = legacy
	return []Finding{{Check: "lg-tls-legacy", Title: "Server still accepts " + strings.Join(legacy, " and "), Severity: SevMedium,
		Port: port, Proto: "tcp", Evidence: "Handshake completed with " + strings.Join(legacy, ", "),
		Solution: "Disable TLS 1.0 and 1.1; require TLS 1.2 or later."}}
}

func isSelfSigned(c *x509.Certificate) bool {
	if !bytes.Equal(c.RawSubject, c.RawIssuer) {
		return false
	}
	// CheckSignatureFrom would demand CA flags that device certificates rarely carry.
	return c.CheckSignature(c.SignatureAlgorithm, c.RawTBSCertificate, c.Signature) == nil
}

func tlsFindings(ti *TLSInfo, port int, public bool, now time.Time) []Finding {
	var fs []Finding
	if !ti.NotAfter.IsZero() {
		switch left := ti.NotAfter.Sub(now); {
		case left < 0:
			fs = append(fs, Finding{Check: "lg-tls-expired", Title: "TLS certificate has expired", Severity: SevMedium, Port: port, Proto: "tcp",
				Evidence: fmt.Sprintf("%s expired %s", ti.Subject, ti.NotAfter.Format("2006-01-02")),
				Solution: "Renew the certificate and install it on this service."})
		case left < 14*24*time.Hour:
			fs = append(fs, Finding{Check: "lg-tls-expiring", Title: "TLS certificate expires within 14 days", Severity: SevLow, Port: port, Proto: "tcp",
				Evidence: fmt.Sprintf("%s expires %s", ti.Subject, ti.NotAfter.Format("2006-01-02")), Solution: "Renew the certificate before it expires."})
		}
	}
	if ti.SelfSigned && public {
		fs = append(fs, Finding{Check: "lg-tls-selfsigned-public", Title: "Internet-facing service uses a self-signed certificate", Severity: SevMedium,
			Port: port, Proto: "tcp", Evidence: ti.Subject, Solution: "Install a certificate from a trusted CA so users are not trained to accept warnings."})
	}
	if strings.Contains(ti.Subject, "[RSA-") {
		fs = append(fs, Finding{Check: "lg-tls-weak-key", Title: "TLS certificate uses an RSA key shorter than 2048 bits", Severity: SevMedium,
			Port: port, Proto: "tcp", Evidence: ti.Subject, Solution: "Reissue the certificate with a 2048-bit (or larger) RSA key or an ECDSA key."})
	}
	return fs
}

// --- banner protocols

func (sc *Scanner) redis(ctx context.Context, ip string, port int) (string, bool) {
	c, err := sc.dial(ctx, ip, port)
	if err != nil {
		return "", false
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(sc.S.Timeout() + time.Second))
	if _, err := io.WriteString(c, "INFO server\r\n"); err != nil {
		return "", false
	}
	b, _ := io.ReadAll(io.LimitReader(c, 8192))
	m := regexp.MustCompile(`redis_version:([0-9.]+)`).FindSubmatch(b)
	if m == nil {
		return "", false
	}
	return string(m[1]), true
}

func (sc *Scanner) memcached(ctx context.Context, ip string, port int) (string, bool) {
	c, err := sc.dial(ctx, ip, port)
	if err != nil {
		return "", false
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(sc.S.Timeout() + time.Second))
	if _, err := io.WriteString(c, "version\r\n"); err != nil {
		return "", false
	}
	line, _ := bufio.NewReader(c).ReadString('\n')
	v, ok := strings.CutPrefix(strings.TrimSpace(line), "VERSION ")
	return v, ok && v != ""
}

// vncNoAuth completes the RFB version exchange and reads the offered security
// types. Type 1 ("None") means no password.
func vncNoAuth(c net.Conn, banner []byte, to time.Duration, port int) (Finding, bool) {
	ver := strings.TrimSpace(string(banner))
	if len(banner) < 12 {
		return Finding{}, false
	}
	_ = c.SetDeadline(time.Now().Add(to + time.Second))
	if _, err := c.Write(banner[:12]); err != nil {
		return Finding{}, false
	}
	none := false
	if strings.HasPrefix(ver, "RFB 003.003") {
		b := make([]byte, 4)
		if _, err := io.ReadFull(c, b); err != nil {
			return Finding{}, false
		}
		none = b[3] == 1 && b[0] == 0 && b[1] == 0 && b[2] == 0
	} else {
		n := make([]byte, 1)
		if _, err := io.ReadFull(c, n); err != nil || n[0] == 0 {
			return Finding{}, false
		}
		types := make([]byte, n[0])
		if _, err := io.ReadFull(c, types); err != nil {
			return Finding{}, false
		}
		none = bytes.IndexByte(types, 1) >= 0
	}
	if !none {
		return Finding{}, false
	}
	return Finding{Check: "lg-vnc-noauth", Title: "VNC server allows connections without a password", Severity: SevCritical, Port: port, Proto: "tcp",
		Evidence: ver + " offers security type None", Solution: "Require VNC authentication, or disable VNC and use an authenticated remote-access tool."}, true
}

// ftpAnonymous tries the published anonymous login and logs straight out.
func ftpAnonymous(c net.Conn, to time.Duration) (string, bool) {
	_ = c.SetDeadline(time.Now().Add(2*to + 2*time.Second))
	r := bufio.NewReader(c)
	send := func(cmd string) string {
		if _, err := io.WriteString(c, cmd+"\r\n"); err != nil {
			return ""
		}
		line, _ := r.ReadString('\n')
		for len(line) >= 4 && line[3] == '-' { // multi-line reply
			line, _ = r.ReadString('\n')
		}
		return strings.TrimSpace(line)
	}
	if !strings.HasPrefix(send("USER anonymous"), "331") {
		return "", false
	}
	reply := send("PASS scanner@example.com")
	_ = send("QUIT")
	if strings.HasPrefix(reply, "230") {
		return "USER anonymous accepted: " + truncate(reply, 120), true
	}
	return "", false
}

// mysqlVersion reads the server greeting (protocol 10): 3-byte length, sequence,
// protocol byte 0x0a, then a NUL-terminated version string.
func mysqlVersion(b []byte) (string, bool) {
	if len(b) < 8 || b[4] != 0x0a {
		return "", false
	}
	end := bytes.IndexByte(b[5:], 0)
	if end <= 0 {
		return "", false
	}
	v := string(b[5 : 5+end])
	if !regexp.MustCompile(`^\d+\.\d+`).MatchString(v) {
		return "", false
	}
	return v, true
}
