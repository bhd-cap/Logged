package scanner

import (
	"regexp"
	"strings"
)

// fingerprint turns a banner or Server header into a product, version and CPE.
// A CPE is only produced when an exact version is present: matching CVEs on a
// product name alone floods clients with findings for releases they don't run.
type fingerprint struct {
	re      *regexp.Regexp // group 1 = version
	product string
	cpes    [][3]string // part, vendor, product
	split   func(v string) (version, update string)
}

var fingerprints = []fingerprint{
	{re: regexp.MustCompile(`SSH-[\d.]+-OpenSSH_([0-9][\w.]*)`), product: "OpenSSH", cpes: [][3]string{{"a", "openbsd", "openssh"}}, split: splitOpenSSH},
	{re: regexp.MustCompile(`SSH-[\d.]+-dropbear_([0-9.]+)`), product: "Dropbear SSH", cpes: [][3]string{{"a", "dropbear_ssh_project", "dropbear_ssh"}}},
	{re: regexp.MustCompile(`\bApache/([0-9]+\.[0-9]+\.[0-9]+)`), product: "Apache HTTP Server", cpes: [][3]string{{"a", "apache", "http_server"}}},
	{re: regexp.MustCompile(`\bnginx/([0-9]+\.[0-9]+\.[0-9]+)`), product: "nginx", cpes: [][3]string{{"a", "f5", "nginx"}, {"a", "nginx", "nginx"}}},
	{re: regexp.MustCompile(`Microsoft-IIS/([0-9]+\.[0-9]+)`), product: "Microsoft IIS", cpes: [][3]string{{"a", "microsoft", "internet_information_services"}}},
	{re: regexp.MustCompile(`\blighttpd/([0-9]+\.[0-9]+\.[0-9]+)`), product: "lighttpd", cpes: [][3]string{{"a", "lighttpd", "lighttpd"}}},
	{re: regexp.MustCompile(`\bOpenSSL/([0-9]+\.[0-9]+\.[0-9]+[a-z]?)`), product: "OpenSSL", cpes: [][3]string{{"a", "openssl", "openssl"}}},
	{re: regexp.MustCompile(`\bPHP/([0-9]+\.[0-9]+\.[0-9]+)`), product: "PHP", cpes: [][3]string{{"a", "php", "php"}}},
	{re: regexp.MustCompile(`Jetty\(([0-9]+\.[0-9]+\.[0-9]+)`), product: "Eclipse Jetty", cpes: [][3]string{{"a", "eclipse", "jetty"}}},
	{re: regexp.MustCompile(`Apache-Coyote/|Apache Tomcat/([0-9]+\.[0-9]+\.[0-9]+)`), product: "Apache Tomcat", cpes: [][3]string{{"a", "apache", "tomcat"}}},
	{re: regexp.MustCompile(`\bProFTPD ([0-9]+\.[0-9]+\.[0-9]+[a-z]?)`), product: "ProFTPD", cpes: [][3]string{{"a", "proftpd", "proftpd"}}},
	{re: regexp.MustCompile(`\(vsFTPd ([0-9]+\.[0-9]+\.[0-9]+)\)`), product: "vsftpd", cpes: [][3]string{{"a", "beasts", "vsftpd"}}},
	{re: regexp.MustCompile(`FileZilla Server(?: version)? ([0-9]+\.[0-9]+\.[0-9]+)`), product: "FileZilla Server", cpes: [][3]string{{"a", "filezilla-project", "filezilla_server"}}},
	{re: regexp.MustCompile(`\bExim ([0-9]+\.[0-9]+(?:\.[0-9]+)?)`), product: "Exim", cpes: [][3]string{{"a", "exim", "exim"}}},
	{re: regexp.MustCompile(`Sendmail ([0-9]+\.[0-9]+\.[0-9]+)`), product: "Sendmail", cpes: [][3]string{{"a", "sendmail", "sendmail"}}},
	{re: regexp.MustCompile(`Redis/([0-9]+\.[0-9]+\.[0-9]+)`), product: "Redis", cpes: [][3]string{{"a", "redis", "redis"}}},
	{re: regexp.MustCompile(`memcached/([0-9]+\.[0-9]+\.[0-9]+)`), product: "Memcached", cpes: [][3]string{{"a", "memcached", "memcached"}}},
	{re: regexp.MustCompile(`^([0-9]+\.[0-9]+\.[0-9]+)-MariaDB`), product: "MariaDB", cpes: [][3]string{{"a", "mariadb", "mariadb"}}},
	{re: regexp.MustCompile(`^(?:5\.5\.5-)?([0-9]+\.[0-9]+\.[0-9]+)(?:-[0-9a-z.]+)?$`), product: "MySQL", cpes: [][3]string{{"a", "oracle", "mysql"}}},
	{re: regexp.MustCompile(`Cisco IOS Software.*?Version ([0-9]+\.[0-9]+\([0-9a-zA-Z]+\)[0-9A-Za-z]*)`), product: "Cisco IOS", cpes: [][3]string{{"o", "cisco", "ios"}}},
	{re: regexp.MustCompile(`Cisco IOS XE Software.*?Version ([0-9]+\.[0-9]+\.[0-9]+[a-z]?)`), product: "Cisco IOS XE", cpes: [][3]string{{"o", "cisco", "ios_xe"}}},
	{re: regexp.MustCompile(`RouterOS ([0-9]+\.[0-9]+(?:\.[0-9]+)?)`), product: "MikroTik RouterOS", cpes: [][3]string{{"o", "mikrotik", "routeros"}}},
}

// applyFingerprint records every product found in text; the first becomes the
// service's product. Text with several components ("Apache/2.4.29 (Ubuntu)
// OpenSSL/1.1.1 PHP/7.2.24") yields a CPE for each.
func (sc *Scanner) applyFingerprint(svc *Service, text string) {
	if text == "" {
		return
	}
	if svc.Name == "mysql" && svc.Product == "" && strings.Contains(text, "MariaDB") {
		text = strings.TrimPrefix(text, "5.5.5-")
	}
	for _, fp := range fingerprints {
		m := fp.re.FindStringSubmatch(text)
		if m == nil {
			continue
		}
		if fp.product == "MySQL" && svc.Name != "mysql" {
			continue // a bare version number only means MySQL on a MySQL greeting
		}
		v := ""
		if len(m) > 1 {
			v = m[1]
		}
		if svc.Product == "" {
			svc.Product, svc.Version = fp.product, v
		}
		if v == "" {
			continue
		}
		for _, c := range fp.cpes {
			ver, upd := v, ""
			if fp.split != nil {
				ver, upd = fp.split(v)
			}
			svc.CPEs = appendUnique(svc.CPEs, cpe(c[0], c[1], c[2], ver, upd))
		}
	}
}

func (sc *Scanner) addCPE(svc *Service, vendor, product, version string) {
	if version != "" {
		svc.CPEs = appendUnique(svc.CPEs, cpe("a", vendor, product, version, ""))
	}
}

// cpe builds a CPE 2.3 formatted string (version and update escaped, lower case).
func cpe(part, vendor, product, version, update string) string {
	s := "cpe:2.3:" + part + ":" + vendor + ":" + product + ":" + cpeEscape(version)
	if update != "" {
		s += ":" + cpeEscape(update)
	}
	return s
}

func cpeEscape(s string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(s) {
		if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '.' || r == '_' || r == '-') {
			b.WriteByte('\\')
		}
		b.WriteRune(r)
	}
	return b.String()
}

// splitOpenSSH: "8.2p1" → ("8.2", "p1"), the way NVD names OpenSSH releases.
func splitOpenSSH(v string) (string, string) {
	if i := strings.IndexByte(v, 'p'); i > 0 {
		return v[:i], v[i:]
	}
	return v, ""
}

func appendUnique(l []string, s string) []string {
	for _, x := range l {
		if x == s {
			return l
		}
	}
	return append(l, s)
}
