package parse

import (
	"regexp"
	"strconv"
	"strings"

	"github.com/bhd-cap/logged/internal/schema"
)

// ---------------------------------------------------------------------------
// CEF / LEEF (generic, then vendor refinements)

func applyCEF(e *schema.Event, c CEF) {
	x := c.Ext
	e.Vendor = c.Vendor
	e.Product = c.Product
	e.SignatureID = c.SignatureID
	e.Signature = c.Name
	e.SourceType = cefSourceType(c.Vendor, c.Product)
	if sev := cefSeverity(c.Severity); sev > 0 {
		e.Severity = sev
	}
	if t, ok := parseEpochOrTime(pick(x, "rt", "end", "start")); ok {
		e.Timestamp = t
	}
	e.SrcIP = pick(x, "src", "c6a2", "sourceTranslatedAddress")
	e.DstIP = pick(x, "dst", "c6a3")
	e.SrcPort = atou16(pick(x, "spt"))
	e.DstPort = atou16(pick(x, "dpt"))
	e.Protocol = pick(x, "proto", "app")
	e.Action = normAction(pick(x, "act", "outcome", "deviceAction"))
	e.User = pick(x, "suser", "duser", "sourceUserName", "src_user_name", "user")
	e.TargetUser = pick(x, "duser", "destinationUserName", "dst_user_name")
	if e.TargetUser == e.User {
		e.TargetUser = ""
	}
	e.SrcHost = pick(x, "shost", "src_machine_name")
	e.DstHost = pick(x, "dhost", "dst_machine_name")
	e.Host = firstNonEmpty(e.Host, pick(x, "dvchost", "deviceExternalId"))
	e.URL = pick(x, "request", "resource")
	e.Domain = pick(x, "destinationDnsDomain", "dns_query")
	e.FilePath = pick(x, "fname", "filePath", "file_name")
	e.FileHash = pick(x, "fileHash", "file_sha256", "file_md5")
	e.BytesIn = atou64(pick(x, "in", "bytesIn"))
	e.BytesOut = atou64(pick(x, "out", "bytesOut"))
	e.Message = firstNonEmpty(pick(x, "msg", "reason"), c.Name)
	e.RuleName = pick(x, "rule_name", "cs1", "deviceCustomString1")
	e.Process = pick(x, "sproc", "dproc")
	e.Application = pick(x, "app", "appi_name", "requestClientApplication")
	for k, v := range x {
		switch k {
		case "src", "dst", "spt", "dpt", "act", "msg", "rt", "suser", "duser", "shost", "dhost", "request", "fname", "fileHash", "in", "out":
			continue
		}
		e.SetAttr(k, v)
	}
	e.Category = cefCategory(e, c)
	if strings.Contains(strings.ToLower(c.Vendor), "check point") {
		refineCheckPoint(e, x)
	}
}

func cefSourceType(vendor, product string) string {
	v := strings.ToLower(vendor + " " + product)
	switch {
	case strings.Contains(v, "check point"), strings.Contains(v, "checkpoint"):
		return "checkpoint"
	case strings.Contains(v, "fortinet"), strings.Contains(v, "fortigate"):
		return "fortinet"
	case strings.Contains(v, "palo alto"):
		return "paloalto"
	case strings.Contains(v, "cisco"):
		return "cisco"
	case strings.Contains(v, "sophos"):
		return "sophos"
	case strings.Contains(v, "trend"):
		return "trendmicro"
	case strings.Contains(v, "barracuda"):
		return "barracuda"
	case strings.Contains(v, "zscaler"):
		return "zscaler"
	case strings.Contains(v, "sentinelone"):
		return "sentinelone"
	case strings.Contains(v, "watchguard"):
		return "watchguard"
	}
	return "cef"
}

func cefSeverity(s string) uint8 {
	if n, err := strconv.Atoi(strings.TrimSpace(s)); err == nil {
		switch {
		case n >= 9:
			return schema.SevCritical
		case n >= 7:
			return schema.SevHigh
		case n >= 4:
			return schema.SevMedium
		case n >= 2:
			return schema.SevLow
		default:
			return schema.SevInfo
		}
	}
	return schema.ParseSeverity(s)
}

func cefCategory(e *schema.Event, c CEF) string {
	l := strings.ToLower(c.Product + " " + c.Name + " " + e.Attrs["cat"] + " " + e.Attrs["product"])
	switch {
	case strings.Contains(l, "ips") || strings.Contains(l, "intrusion") || strings.Contains(l, "anti-bot") || strings.Contains(l, "anti-virus") ||
		strings.Contains(l, "threat") || strings.Contains(l, "malware") || strings.Contains(l, "attack"):
		return schema.CatIDS
	case strings.Contains(l, "url filtering") || strings.Contains(l, "web") || e.URL != "":
		return schema.CatWeb
	case strings.Contains(l, "vpn"):
		return schema.CatVPN
	case strings.Contains(l, "login") || strings.Contains(l, "logon") || strings.Contains(l, "auth") || strings.Contains(l, "identity"):
		return schema.CatAuthentication
	case e.SrcIP != "" && e.DstIP != "":
		return schema.CatNetwork
	}
	return schema.CatSystem
}

func applyLEEF(e *schema.Event, l LEEF) {
	x := l.Attrs
	e.Vendor, e.Product = l.Vendor, l.Product
	e.SignatureID = l.EventID
	e.SourceType = cefSourceType(l.Vendor, l.Product)
	if e.SourceType == "cef" {
		e.SourceType = "leef"
	}
	if t, ok := parseEpochOrTime(pick(x, "devTime", "time")); ok {
		e.Timestamp = t
	}
	e.SrcIP = pick(x, "src", "srcIP")
	e.DstIP = pick(x, "dst", "dstIP")
	e.SrcPort = atou16(pick(x, "srcPort", "s_port"))
	e.DstPort = atou16(pick(x, "dstPort", "service"))
	e.Protocol = pick(x, "proto")
	e.Action = normAction(pick(x, "action", "act"))
	e.User = pick(x, "usrName", "user", "src_user_name")
	e.URL = pick(x, "url", "resource")
	e.BytesOut = atou64(pick(x, "srcBytes", "sent_bytes"))
	e.BytesIn = atou64(pick(x, "dstBytes", "received_bytes"))
	if s := pick(x, "sev", "severity"); s != "" {
		e.Severity = cefSeverity(s)
	}
	e.Message = firstNonEmpty(pick(x, "msg"), l.EventID)
	for k, v := range x {
		e.SetAttr(k, v)
	}
	e.Category = cefCategory(e, CEF{Product: l.Product, Name: l.EventID})
	if e.SourceType == "checkpoint" {
		refineCheckPoint(e, x)
	}
}

// ---------------------------------------------------------------------------
// Check Point (Log Exporter "syslog" format; CEF/LEEF handled above + refineCheckPoint)

func isCheckPointSyslog(sl Syslog) bool {
	if strings.EqualFold(sl.AppName, "CheckPoint") || strings.EqualFold(sl.AppName, "Check Point") {
		return true
	}
	body := firstNonEmpty(sl.SD, sl.Message)
	return strings.HasPrefix(strings.TrimSpace(body), "[") && strings.Contains(body, `:"`) &&
		(strings.Contains(body, "origin:") || strings.Contains(body, "product:") || strings.Contains(body, "action:"))
}

func applyCheckPoint(e *schema.Event, f map[string]string) {
	e.Vendor = "Check Point"
	e.SourceType = "checkpoint"
	e.Product = f["product"]
	if t, ok := parseEpochOrTime(f["time"]); ok {
		e.Timestamp = t
	}
	e.SrcIP = pick(f, "src", "xlatesrc")
	e.DstIP = pick(f, "dst")
	e.SrcPort = atou16(pick(f, "s_port"))
	e.DstPort = atou16(pick(f, "service"))
	e.Protocol = pick(f, "proto")
	e.Action = normAction(f["action"])
	e.RuleName = pick(f, "rule_name", "rule_uid")
	e.User = pick(f, "src_user_name", "user", "client_name")
	e.TargetUser = pick(f, "dst_user_name")
	e.SrcHost = pick(f, "src_machine_name")
	e.DstHost = pick(f, "dst_machine_name")
	e.Host = firstNonEmpty(pick(f, "originsicname", "origin_sic_name"), e.Host)
	e.URL = pick(f, "resource")
	e.Application = pick(f, "appi_name", "app_name", "service_id")
	e.FilePath = pick(f, "file_name")
	e.FileHash = pick(f, "file_sha256", "file_sha1", "file_md5")
	e.BytesOut = atou64(pick(f, "client_outbound_bytes", "sent_bytes", "bytes"))
	e.BytesIn = atou64(pick(f, "client_inbound_bytes", "received_bytes"))
	e.Packets = atou64(pick(f, "packets", "client_outbound_packets"))
	e.DurationMs = atou64(f["elapsed"]) * 1000
	if s := f["severity"]; s != "" {
		e.Severity = schema.ParseSeverity(s)
	}
	e.Message = pick(f, "description", "attack_info", "reason", "msg")
	for k, v := range f {
		e.SetAttr(k, v)
	}
	refineCheckPoint(e, f)
}

// refineCheckPoint sets category/signature from the Check Point blade ("product").
func refineCheckPoint(e *schema.Event, f map[string]string) {
	e.Vendor = "Check Point"
	e.SourceType = "checkpoint"
	prod := strings.ToLower(firstNonEmpty(f["product"], e.Product))
	if f["product"] != "" {
		e.Product = f["product"]
	}
	if e.Host == "" {
		e.Host = pick(f, "origin", "orig", "dvchost")
	}
	sig := pick(f, "protection_name", "attack", "malware_family", "signature")
	switch {
	case strings.Contains(prod, "ips"), strings.Contains(prod, "anti-bot"), strings.Contains(prod, "anti-virus"),
		strings.Contains(prod, "threat emulation"), strings.Contains(prod, "smartdefense"), strings.Contains(prod, "threat extraction"),
		strings.Contains(prod, "anti-malware"), strings.Contains(prod, "zero phishing"):
		e.Category = schema.CatIDS
		e.Signature = firstNonEmpty(sig, e.Signature)
		if e.Severity < schema.SevMedium {
			e.Severity = schema.SevMedium
		}
		if a := pick(f, "action", "act"); a != "" {
			switch strings.ToLower(a) {
			case "prevent", "drop", "block", "reject":
				e.Action = "block"
			case "detect":
				e.Action = "alert"
			}
		}
	case strings.Contains(prod, "url filtering"), strings.Contains(prod, "application control"), strings.Contains(prod, "https inspection"):
		e.Category = schema.CatWeb
		if e.URL == "" {
			e.URL = f["resource"]
		}
	case strings.Contains(prod, "identity awareness"), strings.Contains(prod, "mobile access"), strings.Contains(prod, "smartconsole"),
		strings.Contains(prod, "gaia"), strings.Contains(prod, "secureclient"):
		e.Category = schema.CatAuthentication
		st := strings.ToLower(pick(f, "auth_status", "action", "status"))
		switch {
		case strings.Contains(st, "fail") || strings.Contains(st, "reject") || strings.Contains(st, "denied"):
			e.Outcome = schema.OutcomeFailure
			e.Action = "login"
		case strings.Contains(st, "success") || strings.Contains(st, "log in") || strings.Contains(st, "login") || strings.Contains(st, "accept"):
			e.Outcome = schema.OutcomeSuccess
			e.Action = "login"
		}
		if strings.Contains(prod, "smartconsole") {
			e.Category = schema.CatAudit
		}
	case strings.Contains(prod, "vpn") && (f["vpn_feature_name"] != "" || strings.Contains(strings.ToLower(f["action"]), "key install")):
		e.Category = schema.CatVPN
	case strings.Contains(prod, "harmony endpoint"), strings.Contains(prod, "endpoint"):
		e.Category = schema.CatEndpoint
		e.Signature = firstNonEmpty(sig, e.Signature)
	default:
		if e.SrcIP != "" || e.DstIP != "" {
			e.Category = schema.CatNetwork
		}
	}
	if e.Category == schema.CatNetwork && e.Action == "deny" && e.Severity < schema.SevLow {
		e.Severity = schema.SevLow
	}
}

// ---------------------------------------------------------------------------
// Fortinet FortiGate

func applyFortinet(e *schema.Event, f map[string]string) {
	e.Vendor = "Fortinet"
	e.Product = "FortiGate"
	e.SourceType = "fortinet"
	if t, ok := parseEpochOrTime(f["eventtime"]); ok {
		e.Timestamp = t
	} else if d, tm := f["date"], f["time"]; d != "" && tm != "" {
		if t, ok := parseEpochOrTime(d + " " + tm); ok {
			if tz := f["tz"]; tz != "" {
				if tt, err := timeWithZone(d+" "+tm, tz); err == nil {
					t = tt
				}
			}
			e.Timestamp = t
		}
	}
	e.Host = firstNonEmpty(f["devname"], e.Host)
	e.SrcIP, e.DstIP = f["srcip"], f["dstip"]
	e.SrcPort, e.DstPort = atou16(f["srcport"]), atou16(f["dstport"])
	e.Protocol = f["proto"]
	e.Action = normAction(f["action"])
	e.User = pick(f, "user", "unauthuser", "srcuser")
	e.SrcHost = pick(f, "srcname", "srchost")
	e.DstHost = pick(f, "dstname", "hostname")
	e.Application = pick(f, "app", "service")
	e.BytesOut, e.BytesIn = atou64(f["sentbyte"]), atou64(f["rcvdbyte"])
	e.Packets = atou64(f["sentpkt"]) + atou64(f["rcvdpkt"])
	e.DurationMs = atou64(f["duration"]) * 1000
	e.RuleName = pick(f, "policyname", "policyid")
	e.SrcCountry = cleanCountry(f["srccountry"])
	e.DstCountry = cleanCountry(f["dstcountry"])
	e.Message = pick(f, "msg", "logdesc")
	if lvl := f["level"]; lvl != "" {
		e.Severity = schema.ParseSeverity(lvl)
	}
	for k, v := range f {
		switch k {
		case "date", "time", "eventtime", "srcip", "dstip", "srcport", "dstport", "sentbyte", "rcvdbyte", "msg":
			continue
		}
		e.SetAttr(k, v)
	}
	typ, sub := f["type"], f["subtype"]
	switch typ {
	case "traffic":
		e.Category = schema.CatNetwork
		if e.Action == "deny" {
			e.Severity = max(e.Severity, schema.SevLow)
		}
	case "utm", "attack", "virus", "webfilter", "ips", "anomaly", "dns", "app-ctrl", "dlp":
		if typ != "utm" {
			sub = typ
		}
		switch sub {
		case "webfilter":
			e.Category = schema.CatWeb
			e.URL = firstNonEmpty(f["url"], e.URL)
			e.Domain = f["hostname"]
			if e.URL != "" && !strings.HasPrefix(e.URL, "http") && e.Domain != "" {
				e.URL = "https://" + e.Domain + e.URL
			}
		case "dns":
			e.Category = schema.CatDNS
			e.Domain = f["qname"]
		case "app-ctrl":
			e.Category = schema.CatWeb
		default: // ips, virus, anomaly, botnet, dlp
			e.Category = schema.CatIDS
			e.Signature = pick(f, "attack", "virus", "botnetdomain", "msg")
			e.SignatureID = pick(f, "attackid", "virusid")
			e.FilePath = f["filename"]
			if s := f["crlevel"]; s != "" {
				e.Severity = schema.ParseSeverity(s)
			} else if s := f["severity"]; s != "" {
				e.Severity = schema.ParseSeverity(s)
			}
			if e.Severity < schema.SevMedium {
				e.Severity = schema.SevMedium
			}
			if a := strings.ToLower(f["action"]); a == "dropped" || a == "blocked" || a == "reset" {
				e.Action = "block"
			} else if a == "detected" || a == "monitored" || a == "pass_session" {
				e.Action = "alert"
			}
		}
	case "event":
		desc := strings.ToLower(f["logdesc"] + " " + f["action"] + " " + f["msg"])
		switch {
		case sub == "vpn":
			e.Category = schema.CatVPN
			if strings.Contains(desc, "fail") {
				e.Outcome = schema.OutcomeFailure
			} else if strings.Contains(desc, "up") || strings.Contains(desc, "login") {
				e.Outcome = schema.OutcomeSuccess
			}
			e.SrcIP = firstNonEmpty(e.SrcIP, f["remip"])
		case strings.Contains(desc, "login") || strings.Contains(desc, "logon") || strings.Contains(desc, "auth"):
			e.Category = schema.CatAuthentication
			e.Action = "login"
			st := strings.ToLower(f["status"] + " " + f["logdesc"] + " " + f["action"])
			if strings.Contains(st, "fail") || strings.Contains(st, "denied") {
				e.Outcome = schema.OutcomeFailure
			} else if strings.Contains(st, "success") || strings.Contains(st, "logon") || strings.Contains(st, "login") {
				e.Outcome = schema.OutcomeSuccess
			}
			e.SrcIP = firstNonEmpty(e.SrcIP, f["srcip"], cleanIP(f["ui"]))
		case strings.Contains(desc, "config") || strings.Contains(desc, "attribute configured") || strings.Contains(desc, "object"):
			e.Category = schema.CatAudit
			e.Action = "modify"
		default:
			e.Category = schema.CatSystem
		}
	default:
		e.Category = schema.CatNetwork
	}
}

func cleanCountry(c string) string { return NormalizeCountry(c) }

// ---------------------------------------------------------------------------
// Cisco ASA / FTD

var (
	reASAID     = regexp.MustCompile(`%(?:ASA|FTD|PIX)-(\d)-(\d{6}):\s*(.*)`)
	reASAFromTo = regexp.MustCompile(`(?i)from\s+(?:([\w-]+):)?([0-9a-f.:]+)[/(](\d+)\)?\s+to\s+(?:([\w-]+):)?([0-9a-f.:]+)[/(](\d+)`)
	reASADeny   = regexp.MustCompile(`(?i)^Deny\s+(\w+)\s+src\s+([\w-]+):([0-9a-f.:]+)(?:/(\d+))?\s+dst\s+([\w-]+):([0-9a-f.:]+)(?:/(\d+))?`)
	reASAGroup  = regexp.MustCompile(`by access-group\s+"?([^"\s]+)"?`)
	reASAACL    = regexp.MustCompile(`(?i)access-list\s+(\S+)\s+(permitted|denied|est-allowed)\s+(\w+)\s+([\w-]+)/([0-9a-f.:]+)\((\d+)\)\s+->\s+([\w-]+)/([0-9a-f.:]+)\((\d+)\)`)
	reASABuilt  = regexp.MustCompile(`(?i)^Built\s+(inbound|outbound)\s+(\w+)\s+connection\s+\d+\s+for\s+([\w-]+):([0-9a-f.:]+)/(\d+)\s+\([^)]*\)\s+to\s+([\w-]+):([0-9a-f.:]+)/(\d+)`)
	reASATear   = regexp.MustCompile(`(?i)^Teardown\s+(\w+)\s+connection\s+\d+\s+for\s+([\w-]+):([0-9a-f.:]+)/(\d+)\s+to\s+([\w-]+):([0-9a-f.:]+)/(\d+)\s+duration\s+(\d+):(\d+):(\d+)\s+bytes\s+(\d+)`)
	reASAUser   = regexp.MustCompile(`(?i)(?:user\s*=\s*|User\s+<|Uname:\s*|for user\s+"?|User\s+')([^\s>":',]+)`)
	reASAIP     = regexp.MustCompile(`(?i)(?:user IP\s*=\s*|IP\s+<|IP address:\s*|from\s+)([0-9a-f.:]{7,})`)
)

func applyCiscoASA(e *schema.Event, msg string) {
	e.Vendor = "Cisco"
	e.Product = "ASA"
	if strings.Contains(msg, "%FTD-") {
		e.Product = "FTD"
	}
	e.SourceType = "cisco_asa"
	m := reASAID.FindStringSubmatch(msg)
	if m == nil {
		e.Category = schema.CatSystem
		return
	}
	sev, _ := strconv.Atoi(m[1])
	e.Severity = SyslogSeverityToLevel(sev)
	id, body := m[2], m[3]
	e.SignatureID = id
	e.Message = body
	e.Category = schema.CatNetwork
	switch {
	case strings.HasPrefix(id, "106"):
		e.Action = "deny"
		if mm := reASADeny.FindStringSubmatch(body); mm != nil {
			e.Protocol = mm[1]
			e.SrcIP, e.SrcPort = mm[3], atou16(mm[4])
			e.DstIP, e.DstPort = mm[6], atou16(mm[7])
			e.SetAttr("src_zone", mm[2])
			e.SetAttr("dst_zone", mm[5])
			if g := reASAGroup.FindStringSubmatch(body); g != nil {
				e.RuleName = g[1]
			}
		} else if mm := reASAACL.FindStringSubmatch(body); mm != nil {
			e.RuleName = mm[1]
			e.Action = normAction(mm[2])
			e.Protocol = mm[3]
			e.SrcIP, e.SrcPort = mm[5], atou16(mm[6])
			e.DstIP, e.DstPort = mm[8], atou16(mm[9])
		} else if mm := reASAFromTo.FindStringSubmatch(body); mm != nil {
			e.SrcIP, e.SrcPort = mm[2], atou16(mm[3])
			e.DstIP, e.DstPort = mm[5], atou16(mm[6])
			for _, p := range []string{"TCP", "UDP", "ICMP"} {
				if strings.Contains(body, p) {
					e.Protocol = p
				}
			}
		}
		if e.Severity < schema.SevLow {
			e.Severity = schema.SevLow
		}
	case id == "302013" || id == "302015" || id == "302020":
		e.Action = "allow"
		if mm := reASABuilt.FindStringSubmatch(body); mm != nil {
			e.Protocol = mm[2]
			// ASA "for" side is the initiator for outbound, responder for inbound.
			a, ap := mm[4], atou16(mm[5])
			b, bp := mm[7], atou16(mm[8])
			if strings.EqualFold(mm[1], "outbound") {
				e.SrcIP, e.SrcPort, e.DstIP, e.DstPort = b, bp, a, ap
			} else {
				e.SrcIP, e.SrcPort, e.DstIP, e.DstPort = a, ap, b, bp
			}
		}
	case id == "302014" || id == "302016" || id == "302021":
		e.Action = "allow"
		e.SetAttr("session", "end")
		if mm := reASATear.FindStringSubmatch(body); mm != nil {
			e.Protocol = mm[1]
			e.SrcIP, e.SrcPort = mm[3], atou16(mm[4])
			e.DstIP, e.DstPort = mm[6], atou16(mm[7])
			h, _ := strconv.Atoi(mm[8])
			mi, _ := strconv.Atoi(mm[9])
			s, _ := strconv.Atoi(mm[10])
			e.DurationMs = uint64((h*3600 + mi*60 + s) * 1000)
			e.BytesOut = atou64(mm[11])
		}
	case id == "113004" || id == "113012" || id == "605005" || id == "611101" || id == "716038" || id == "113039" || id == "722051" || id == "734001":
		e.Category = schema.CatAuthentication
		e.Action = "login"
		e.Outcome = schema.OutcomeSuccess
		if id == "113039" || id == "722051" || id == "716038" {
			e.Category = schema.CatVPN
		}
	case id == "113005" || id == "113015" || id == "605004" || id == "611102" || id == "716039" || id == "113021":
		e.Category = schema.CatAuthentication
		e.Action = "login"
		e.Outcome = schema.OutcomeFailure
		e.Severity = max(e.Severity, schema.SevLow)
	case id == "111008" || id == "111010" || id == "502103" || id == "505015":
		e.Category = schema.CatAudit
		e.Action = "modify"
	case strings.HasPrefix(id, "4000") || strings.HasPrefix(id, "4001") || id == "733100" || id == "733104" || id == "733105":
		e.Category = schema.CatIDS
		e.Action = "alert"
		e.Signature = body
		e.Severity = max(e.Severity, schema.SevMedium)
	default:
		e.Category = schema.CatSystem
	}
	if e.Category == schema.CatAuthentication || e.Category == schema.CatVPN || e.Category == schema.CatAudit {
		if mm := reASAUser.FindStringSubmatch(body); mm != nil && mm[1] != "*****" {
			e.User = mm[1]
		}
		if mm := reASAIP.FindStringSubmatch(body); mm != nil {
			e.SrcIP = mm[1]
		}
		if mm := reASAFromTo.FindStringSubmatch(body); mm != nil && e.SrcIP == "" {
			e.SrcIP = mm[2]
		}
	}
}

// ---------------------------------------------------------------------------
// SonicWall

func applySonicWall(e *schema.Event, f map[string]string) {
	e.Vendor = "SonicWall"
	e.SourceType = "sonicwall"
	e.Product = "SonicOS"
	if t, ok := parseEpochOrTime(f["time"]); ok {
		e.Timestamp = t
	}
	e.Host = firstNonEmpty(f["sn"], e.Host)
	e.SrcIP, e.SrcPort = splitIPPort(f["src"])
	e.DstIP, e.DstPort = splitIPPort(f["dst"])
	e.Protocol = f["proto"]
	e.User = strings.Trim(pick(f, "usr", "user"), `"`)
	e.DstHost = f["dstname"]
	e.Application = f["appname"]
	e.BytesOut, e.BytesIn = atou64(f["sent"]), atou64(f["rcvd"])
	e.RuleName = f["rule"]
	e.Message = f["msg"]
	if p := f["pri"]; p != "" {
		if n, err := strconv.Atoi(p); err == nil {
			e.Severity = SyslogSeverityToLevel(n)
		}
	}
	fa := strings.ToLower(f["fw_action"])
	switch fa {
	case "drop", "deny", "reject":
		e.Action = "deny"
	case "forward", "accept":
		e.Action = "allow"
	case "":
	default:
		e.Action = normAction(fa)
	}
	for k, v := range f {
		e.SetAttr(k, v)
	}
	msg := strings.ToLower(f["msg"])
	cat := f["c"]
	switch {
	case strings.Contains(msg, "ips detection") || strings.Contains(msg, "ips prevention") || strings.Contains(msg, "gav") ||
		strings.Contains(msg, "botnet") || strings.Contains(msg, "possible") || strings.Contains(msg, "spyware") || f["ipscat"] != "":
		e.Category = schema.CatIDS
		e.Signature = firstNonEmpty(f["ipscat"], f["msg"])
		e.Severity = max(e.Severity, schema.SevMedium)
	case strings.Contains(msg, "web site") || strings.Contains(msg, "cfs") || f["arg"] != "" && e.DstHost != "":
		e.Category = schema.CatWeb
		if e.DstHost != "" {
			e.URL = "http://" + e.DstHost + f["arg"]
			e.Domain = e.DstHost
		}
	case strings.Contains(msg, "login") || strings.Contains(msg, "logged in") || strings.Contains(msg, "authentication"):
		e.Category = schema.CatAuthentication
		e.Action = "login"
		if strings.Contains(msg, "fail") || strings.Contains(msg, "denied") || strings.Contains(msg, "lockout") {
			e.Outcome = schema.OutcomeFailure
		} else {
			e.Outcome = schema.OutcomeSuccess
		}
	case strings.Contains(msg, "vpn") || strings.Contains(msg, "ike") || strings.Contains(msg, "ipsec"):
		e.Category = schema.CatVPN
	case cat == "1024" || cat == "262144" || e.SrcIP != "":
		e.Category = schema.CatNetwork
		if strings.Contains(msg, "drop") || strings.Contains(msg, "denied") {
			e.Action = "deny"
		}
	default:
		e.Category = schema.CatSystem
	}
}

// ---------------------------------------------------------------------------
// Palo Alto Networks (CSV syslog)

var rePANHead = regexp.MustCompile(`^\d+,\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2},[^,]*,(TRAFFIC|THREAT|SYSTEM|CONFIG|GLOBALPROTECT|USERID|AUTHENTICATION|HIPMATCH|DECRYPTION),`)

func isPaloAltoCSV(msg string) bool { return rePANHead.MatchString(msg) }

func applyPaloAlto(e *schema.Event, msg string) {
	e.Vendor = "Palo Alto Networks"
	e.Product = "PAN-OS"
	e.SourceType = "paloalto"
	f := splitCSV(msg)
	get := func(i int) string {
		if i < len(f) {
			return f[i]
		}
		return ""
	}
	typ := get(3)
	e.SetAttr("pan_type", typ)
	e.SetAttr("pan_subtype", get(4))
	e.SetAttr("serial", get(2))
	if t, ok := parseEpochOrTime(get(6)); ok {
		e.Timestamp = t
	}
	switch typ {
	case "TRAFFIC", "THREAT":
		e.SrcIP, e.DstIP = get(7), get(8)
		e.RuleName = get(11)
		e.User = get(12)
		e.TargetUser = get(13)
		e.Application = get(14)
		e.SetAttr("src_zone", get(16))
		e.SetAttr("dst_zone", get(17))
		e.SrcPort, e.DstPort = atou16(get(24)), atou16(get(25))
		e.Protocol = get(29)
		e.Action = normAction(get(30))
		if typ == "TRAFFIC" {
			e.Category = schema.CatNetwork
			e.BytesOut, e.BytesIn = atou64(get(32)), atou64(get(33))
			e.Packets = atou64(get(34))
			e.DurationMs = atou64(get(36)) * 1000
			e.SetAttr("url_category", get(37))
			e.SrcCountry, e.DstCountry = cleanCountry(get(41)), cleanCountry(get(42))
			if e.Action == "deny" {
				e.Severity = schema.SevLow
			}
		} else {
			sub := get(4)
			misc := strings.Trim(get(31), `"`)
			e.Signature = get(32)
			if i := strings.LastIndex(e.Signature, "("); i > 0 && strings.HasSuffix(e.Signature, ")") {
				e.SignatureID = e.Signature[i+1 : len(e.Signature)-1]
				e.Signature = e.Signature[:i]
			}
			e.Severity = schema.ParseSeverity(get(34))
			e.SetAttr("pan_direction", get(35))
			e.SrcCountry, e.DstCountry = cleanCountry(get(38)), cleanCountry(get(39))
			if sub == "url" {
				e.Category = schema.CatWeb
				e.URL = misc
				e.SetAttr("url_category", get(33))
			} else {
				e.Category = schema.CatIDS
				e.FilePath = misc
				if e.Severity < schema.SevMedium && sub != "file" {
					e.Severity = schema.SevMedium
				}
			}
			switch e.Action {
			case "deny":
				e.Action = "block"
			case "allow":
				e.Action = "alert"
			}
		}
	case "GLOBALPROTECT":
		e.Category = schema.CatVPN
		e.Message = msg
		lower := strings.ToLower(msg)
		if strings.Contains(lower, "failure") || strings.Contains(lower, "fail") {
			e.Outcome = schema.OutcomeFailure
		} else if strings.Contains(lower, "success") {
			e.Outcome = schema.OutcomeSuccess
		}
	case "SYSTEM":
		e.Category = schema.CatSystem
		e.Severity = schema.ParseSeverity(get(13))
		e.Message = strings.Trim(get(14), `"`)
		lower := strings.ToLower(e.Message)
		if strings.Contains(lower, "authenticat") || strings.Contains(lower, "login") {
			e.Category = schema.CatAuthentication
			e.Action = "login"
			if strings.Contains(lower, "fail") {
				e.Outcome = schema.OutcomeFailure
			} else {
				e.Outcome = schema.OutcomeSuccess
			}
		}
	case "CONFIG":
		e.Category = schema.CatAudit
		e.Action = "modify"
		e.User = get(10)
		e.Message = "config " + get(11) + " " + get(12)
	default:
		e.Category = schema.CatSystem
	}
}

func splitCSV(s string) []string {
	out := make([]string, 0, 64)
	var b strings.Builder
	inQ := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == '"':
			if inQ && i+1 < len(s) && s[i+1] == '"' {
				b.WriteByte('"')
				i++
			} else {
				inQ = !inQ
			}
		case c == ',' && !inQ:
			out = append(out, b.String())
			b.Reset()
		default:
			b.WriteByte(c)
		}
	}
	return append(out, b.String())
}

// ---------------------------------------------------------------------------
// pfSense / OPNsense filterlog

func applyPfSense(e *schema.Event, msg string) {
	e.Vendor = "Netgate"
	e.Product = "pfSense"
	e.SourceType = "pfsense"
	e.Category = schema.CatNetwork
	f := strings.Split(msg, ",")
	get := func(i int) string {
		if i < len(f) {
			return f[i]
		}
		return ""
	}
	e.RuleName = get(0)
	e.SetAttr("interface", get(4))
	e.Action = normAction(get(6))
	e.SetAttr("fw_direction", get(7))
	switch get(8) {
	case "4":
		e.Protocol = get(16)
		e.SrcIP, e.DstIP = get(18), get(19)
		if p := strings.ToLower(e.Protocol); p == "tcp" || p == "udp" {
			e.SrcPort, e.DstPort = atou16(get(20)), atou16(get(21))
		}
		e.BytesOut = atou64(get(17))
	case "6":
		e.Protocol = get(12)
		e.SrcIP, e.DstIP = get(15), get(16)
		if p := strings.ToLower(e.Protocol); p == "tcp" || p == "udp" {
			e.SrcPort, e.DstPort = atou16(get(17)), atou16(get(18))
		}
		e.BytesOut = atou64(get(14))
	}
	if e.Action == "deny" {
		e.Severity = schema.SevLow
	}
}

// ---------------------------------------------------------------------------
// Cisco Meraki MX/MR/MS

func isMeraki(sl Syslog) bool {
	switch sl.AppName {
	case "flows", "urls", "ids-alerts", "security_event", "events", "firewall", "vpn_firewall", "cellular_firewall", "airmarshal_events", "ip_flow_start", "ip_flow_end":
		return true
	}
	return false
}

var reMerakiPattern = regexp.MustCompile(`pattern:\s*(\d+\s+)?(allow|deny|1|0)`)

func applyMeraki(e *schema.Event, sl Syslog) {
	e.Vendor = "Cisco"
	e.Product = "Meraki"
	e.SourceType = "meraki"
	msg := sl.Message
	f := ParseKV(msg)
	e.SrcIP, e.SrcPort = splitIPPort(f["src"])
	if e.SrcPort == 0 {
		e.SrcPort = atou16(f["sport"])
	}
	e.DstIP, e.DstPort = splitIPPort(f["dst"])
	if e.DstPort == 0 {
		e.DstPort = atou16(f["dport"])
	}
	e.Protocol = f["protocol"]
	for k, v := range f {
		e.SetAttr(k, v)
	}
	typ := sl.AppName
	switch typ {
	case "flows", "firewall", "vpn_firewall", "cellular_firewall", "ip_flow_start", "ip_flow_end":
		e.Category = schema.CatNetwork
		if m := reMerakiPattern.FindStringSubmatch(msg); m != nil {
			switch m[2] {
			case "allow", "1":
				e.Action = "allow"
			default:
				e.Action = "deny"
				e.Severity = schema.SevLow
			}
		}
		if typ == "ip_flow_start" || typ == "ip_flow_end" {
			e.Action = "allow"
		}
	case "urls":
		e.Category = schema.CatWeb
		if i := strings.Index(msg, "request: "); i >= 0 {
			parts := strings.Fields(msg[i+9:])
			if len(parts) >= 2 {
				e.SetAttr("http_method", parts[0])
				e.URL = parts[1]
			}
		}
		e.Action = "allow"
	case "ids-alerts":
		e.Category = schema.CatIDS
		e.Action = "alert"
		e.SignatureID = f["signature"]
		if i := strings.Index(msg, "message: "); i >= 0 {
			e.Signature = strings.TrimSpace(msg[i+9:])
		}
		switch f["priority"] {
		case "1":
			e.Severity = schema.SevHigh
		case "2":
			e.Severity = schema.SevMedium
		default:
			e.Severity = schema.SevLow
		}
		if strings.Contains(msg, "blocked") {
			e.Action = "block"
		}
	case "security_event":
		e.Category = schema.CatIDS
		e.URL = f["url"]
		e.FileHash = f["sha256"]
		e.Signature = firstNonEmpty(f["name"], f["disposition"], "security_event")
		e.Action = normAction(f["action"])
		e.Severity = schema.SevHigh
	default:
		e.Category = schema.CatSystem
		lower := strings.ToLower(msg)
		if strings.Contains(lower, "vpn") {
			e.Category = schema.CatVPN
		}
		if strings.Contains(lower, "8021x") || strings.Contains(lower, "auth") {
			e.Category = schema.CatAuthentication
			if strings.Contains(lower, "fail") || strings.Contains(lower, "deauth") {
				e.Outcome = schema.OutcomeFailure
			} else {
				e.Outcome = schema.OutcomeSuccess
			}
		}
	}
}

// ---------------------------------------------------------------------------
// Generic key=value fallback

func applyGenericKV(e *schema.Event, f map[string]string) {
	e.SrcIP = firstNonEmpty(e.SrcIP, cleanIP(pick(f, "src", "srcip", "src_ip", "source", "sip", "client")))
	e.DstIP = firstNonEmpty(e.DstIP, cleanIP(pick(f, "dst", "dstip", "dst_ip", "destination", "dip", "server")))
	if e.SrcPort == 0 {
		e.SrcPort = atou16(pick(f, "spt", "sport", "srcport", "src_port"))
	}
	if e.DstPort == 0 {
		e.DstPort = atou16(pick(f, "dpt", "dport", "dstport", "dst_port"))
	}
	e.Protocol = firstNonEmpty(e.Protocol, pick(f, "proto", "protocol"))
	if a := pick(f, "action", "act", "fw_action", "disposition"); a != "" {
		e.Action = normAction(a)
	}
	e.User = firstNonEmpty(e.User, pick(f, "user", "usr", "username", "suser"))
	for k, v := range f {
		e.SetAttr(k, v)
	}
	if e.SrcIP != "" && e.DstIP != "" {
		e.Category = schema.CatNetwork
	}
}
