package parse

import (
	"encoding/json"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/bhd-cap/logged/internal/schema"
)

func timeWithZone(local, tz string) (time.Time, error) {
	tz = strings.Trim(tz, `"`)
	if len(tz) == 5 && (tz[0] == '+' || tz[0] == '-') {
		return time.Parse("2006-01-02 15:04:05 -0700", local+" "+tz)
	}
	loc, err := time.LoadLocation(tz)
	if err != nil {
		return time.Time{}, err
	}
	return time.ParseInLocation("2006-01-02 15:04:05", local, loc)
}

// ---------------------------------------------------------------------------
// Linux auth (sshd, sudo, su, account management)

var (
	reSSHFail    = regexp.MustCompile(`Failed (\S+) for (?:invalid user )?(\S+) from ([0-9a-fA-F.:]+) port (\d+)`)
	reSSHAccept  = regexp.MustCompile(`Accepted (\S+) for (\S+) from ([0-9a-fA-F.:]+) port (\d+)`)
	reSSHInvalid = regexp.MustCompile(`Invalid user (\S*) from ([0-9a-fA-F.:]+)(?: port (\d+))?`)
	reSSHMaxAuth = regexp.MustCompile(`maximum authentication attempts exceeded for (?:invalid user )?(\S+) from ([0-9a-fA-F.:]+)`)
	reSudoCmd    = regexp.MustCompile(`^\s*(\S+) : (?:(\d+) incorrect password attempts ; )?TTY=(\S+) ; PWD=(\S+) ; USER=(\S+) ; COMMAND=(.*)$`)
	rePAMFail    = regexp.MustCompile(`pam_unix\((\S+):auth\): authentication failure;.*?(?:ruser=(\S*))?.*?(?:rhost=(\S*))?\s+user=(\S+)`)
	reNewUser    = regexp.MustCompile(`new user: name=([^,]+),`)
	reDelUser    = regexp.MustCompile(`delete user '([^']+)'`)
	reGroupAdd   = regexp.MustCompile(`add '([^']+)' to (?:shadow )?group '([^']+)'`)
	reSuOK       = regexp.MustCompile(`\(to (\S+)\) (\S+) on`)
)

func applyLinux(e *schema.Event, app, msg string) {
	e.SourceType = "linux"
	e.Vendor = "Linux"
	e.Product = app
	e.Process = app
	switch {
	case app == "sshd":
		e.Category = schema.CatAuthentication
		e.Application = "ssh"
		e.DstPort = 22
		if m := reSSHFail.FindStringSubmatch(msg); m != nil {
			e.Action, e.Outcome = "login", schema.OutcomeFailure
			e.SetAttr("auth_method", m[1])
			e.User, e.SrcIP, e.SrcPort = m[2], m[3], atou16(m[4])
			if strings.Contains(msg, "invalid user") {
				e.SetAttr("invalid_user", "true")
			}
			e.Severity = schema.SevLow
		} else if m := reSSHAccept.FindStringSubmatch(msg); m != nil {
			e.Action, e.Outcome = "login", schema.OutcomeSuccess
			e.SetAttr("auth_method", m[1])
			e.User, e.SrcIP, e.SrcPort = m[2], m[3], atou16(m[4])
		} else if m := reSSHInvalid.FindStringSubmatch(msg); m != nil {
			e.Action, e.Outcome = "login", schema.OutcomeFailure
			e.User, e.SrcIP, e.SrcPort = m[1], m[2], atou16(m[3])
			e.SetAttr("invalid_user", "true")
			e.Severity = schema.SevLow
		} else if m := reSSHMaxAuth.FindStringSubmatch(msg); m != nil {
			e.Action, e.Outcome = "login", schema.OutcomeFailure
			e.User, e.SrcIP = m[1], m[2]
			e.Severity = schema.SevMedium
		} else {
			e.Category = schema.CatSystem
		}
	case app == "sudo":
		e.Category = schema.CatAuthentication
		if m := reSudoCmd.FindStringSubmatch(msg); m != nil {
			e.User = m[1]
			e.TargetUser = m[5]
			e.CommandLine = strings.TrimSpace(m[6])
			e.Action = "sudo"
			if m[2] != "" {
				e.Outcome = schema.OutcomeFailure
				e.Severity = schema.SevMedium
				e.SetAttr("failed_attempts", m[2])
			} else {
				e.Outcome = schema.OutcomeSuccess
				e.Category = schema.CatEndpoint
			}
		}
	case strings.Contains(msg, "authentication failure"):
		e.Category = schema.CatAuthentication
		e.Action, e.Outcome = "login", schema.OutcomeFailure
		if m := rePAMFail.FindStringSubmatch(msg); m != nil {
			e.SetAttr("pam_service", m[1])
			e.User = firstNonEmpty(m[2], m[4])
			e.TargetUser = m[4]
			if e.TargetUser == e.User {
				e.TargetUser = ""
			}
			e.SrcIP = cleanIP(m[3])
		}
		e.Severity = schema.SevLow
	case app == "su":
		e.Category = schema.CatAuthentication
		if m := reSuOK.FindStringSubmatch(msg); m != nil {
			e.TargetUser, e.User = m[1], m[2]
			e.Action, e.Outcome = "su", schema.OutcomeSuccess
		}
	case app == "useradd" || app == "userdel" || app == "usermod" || app == "groupadd" || app == "passwd":
		e.Category = schema.CatIAM
		if m := reNewUser.FindStringSubmatch(msg); m != nil {
			e.Action, e.TargetUser = "user_created", m[1]
		} else if m := reDelUser.FindStringSubmatch(msg); m != nil {
			e.Action, e.TargetUser = "user_deleted", m[1]
		} else if m := reGroupAdd.FindStringSubmatch(msg); m != nil {
			e.Action, e.TargetUser = "group_member_added", m[1]
			e.SetAttr("group", m[2])
			if g := strings.ToLower(m[2]); g == "sudo" || g == "wheel" || g == "admin" || g == "root" {
				e.Severity = schema.SevMedium
				e.AddTag("privileged_group")
			}
		} else if app == "passwd" {
			e.Action = "password_change"
		}
		e.Outcome = schema.OutcomeSuccess
	default:
		e.Category = schema.CatSystem
	}
}

// ---------------------------------------------------------------------------
// DNS servers (BIND / dnsmasq / Pi-hole / unbound) text logs

var (
	reBind    = regexp.MustCompile(`client (?:@\S+ )?([0-9a-fA-F.:]+)#(\d+) \(([^)]+)\): query: (\S+) IN (\S+)`)
	reDnsmasq = regexp.MustCompile(`query\[(\w+)\] (\S+) from ([0-9a-fA-F.:]+)`)
	reUnbound = regexp.MustCompile(`info: ([0-9a-fA-F.:]+) (\S+)\. (\S+) IN`)
)

func applyDNSText(e *schema.Event, app, msg string) bool {
	if m := reBind.FindStringSubmatch(msg); m != nil {
		e.SrcIP, e.SrcPort, e.Domain = m[1], atou16(m[2]), strings.TrimSuffix(m[4], ".")
		e.SetAttr("dns_qtype", m[5])
	} else if m := reDnsmasq.FindStringSubmatch(msg); m != nil {
		e.SetAttr("dns_qtype", m[1])
		e.Domain, e.SrcIP = strings.TrimSuffix(m[2], "."), m[3]
	} else if m := reUnbound.FindStringSubmatch(msg); m != nil {
		e.SrcIP, e.Domain = m[1], m[2]
		e.SetAttr("dns_qtype", m[3])
	} else {
		return false
	}
	e.SourceType = "dns"
	e.Product = app
	e.Category = schema.CatDNS
	e.Action = "query"
	e.Protocol = "udp"
	e.DstPort = 53
	return true
}

// ---------------------------------------------------------------------------
// Windows Security events (Winlogbeat / NXLog / Elastic Agent / WEF JSON)

func isWindows(f map[string]string) bool {
	if f["winlog.event_id"] != "" || f["winlog.channel"] != "" {
		return true
	}
	if f["EventID"] != "" && (f["Channel"] != "" || f["SourceName"] != "" || f["ProviderName"] != "" || f["Hostname"] != "") {
		return true
	}
	return false
}

func winField(f map[string]string, name string) string {
	return pick(f, "winlog.event_data."+name, "EventData."+name, "event_data."+name, name)
}

func applyWindows(e *schema.Event, f map[string]string) {
	e.SourceType = "windows"
	e.Vendor = "Microsoft"
	e.Product = "Windows"
	id := pick(f, "winlog.event_id", "event.code", "EventID")
	channel := pick(f, "winlog.channel", "Channel")
	e.SignatureID = id
	e.SetAttr("event_id", id)
	e.SetAttr("channel", channel)
	if t, ok := parseEpochOrTime(pick(f, "@timestamp", "EventTime", "TimeCreated", "timestamp")); ok {
		e.Timestamp = t
	}
	e.Host = pick(f, "winlog.computer_name", "host.name", "Hostname", "Computer", "computer_name")
	e.Message = pick(f, "message", "Message")
	if i := strings.IndexAny(e.Message, "\r\n"); i > 0 {
		e.Message = e.Message[:i]
	}
	user := winField(f, "TargetUserName")
	domain := winField(f, "TargetDomainName")
	subj := winField(f, "SubjectUserName")
	ip := cleanIP(winField(f, "IpAddress"))
	ws := winField(f, "WorkstationName")
	e.SrcIP = ip
	e.SrcHost = strings.TrimPrefix(ws, `\\`)
	e.UserDomain = domain
	switch id {
	case "4624", "4625", "4648", "4771", "4776", "4768", "4769":
		e.Category = schema.CatAuthentication
		e.Action = "login"
		e.User = user
		e.SetAttr("logon_type", winField(f, "LogonType"))
		e.SetAttr("logon_process", winField(f, "LogonProcessName"))
		e.SetAttr("auth_package", winField(f, "AuthenticationPackageName"))
		switch id {
		case "4624":
			e.Outcome = schema.OutcomeSuccess
		case "4625", "4771":
			e.Outcome = schema.OutcomeFailure
			e.Severity = schema.SevLow
			e.SetAttr("failure_status", winField(f, "Status"))
			e.SetAttr("failure_substatus", winField(f, "SubStatus"))
		case "4776":
			if st := winField(f, "Status"); st != "" && st != "0x0" {
				e.Outcome = schema.OutcomeFailure
			} else {
				e.Outcome = schema.OutcomeSuccess
			}
			e.User = firstNonEmpty(user, winField(f, "TargetUserName"))
		case "4768", "4769":
			e.Action = "kerberos_ticket"
			if st := winField(f, "Status"); st != "" && st != "0x0" {
				e.Outcome = schema.OutcomeFailure
			} else {
				e.Outcome = schema.OutcomeSuccess
			}
			e.SetAttr("ticket_encryption", winField(f, "TicketEncryptionType"))
			e.SetAttr("service_name", winField(f, "ServiceName"))
		case "4648":
			e.Action = "explicit_credentials"
			e.User = subj
			e.TargetUser = user
			e.Outcome = schema.OutcomeSuccess
		}
	case "4634", "4647":
		e.Category = schema.CatAuthentication
		e.Action, e.Outcome, e.User = "logout", schema.OutcomeSuccess, user
	case "4740":
		e.Category = schema.CatIAM
		e.Action, e.Outcome = "account_locked", schema.OutcomeSuccess
		e.TargetUser = user
		e.Severity = schema.SevMedium
	case "4720", "4722", "4723", "4724", "4725", "4726", "4738", "4767":
		e.Category = schema.CatIAM
		e.User = subj
		e.TargetUser = user
		e.Outcome = schema.OutcomeSuccess
		e.Action = map[string]string{"4720": "user_created", "4722": "user_enabled", "4723": "password_change", "4724": "password_reset",
			"4725": "user_disabled", "4726": "user_deleted", "4738": "user_modified", "4767": "user_unlocked"}[id]
		if id == "4720" || id == "4726" || id == "4724" {
			e.Severity = schema.SevLow
		}
	case "4728", "4732", "4756", "4729", "4733", "4757":
		e.Category = schema.CatIAM
		e.User = subj
		e.TargetUser = firstNonEmpty(winField(f, "MemberName"), winField(f, "MemberSid"))
		if i := strings.Index(strings.ToUpper(e.TargetUser), "CN="); i >= 0 {
			rest := e.TargetUser[i+3:]
			if j := strings.IndexByte(rest, ','); j > 0 {
				rest = rest[:j]
			}
			e.TargetUser = rest
		}
		group := user // TargetUserName holds the group name for these events
		e.SetAttr("group", group)
		if id == "4728" || id == "4732" || id == "4756" {
			e.Action = "group_member_added"
		} else {
			e.Action = "group_member_removed"
		}
		e.Outcome = schema.OutcomeSuccess
		if isPrivilegedGroup(group) {
			e.AddTag("privileged_group")
			e.Severity = schema.SevMedium
		}
	case "4672":
		e.Category = schema.CatAuthentication
		e.Action, e.Outcome, e.User = "special_privileges", schema.OutcomeSuccess, subj
	case "4688":
		e.Category = schema.CatEndpoint
		e.Action = "process_created"
		e.User = subj
		e.Process = winField(f, "NewProcessName")
		e.CommandLine = winField(f, "CommandLine")
		e.SetAttr("parent_process", winField(f, "ParentProcessName"))
		e.Outcome = schema.OutcomeSuccess
	case "1102", "104":
		e.Category = schema.CatAudit
		e.Action = "log_cleared"
		e.User = firstNonEmpty(winField(f, "SubjectUserName"), pick(f, "winlog.user_data.SubjectUserName", "UserData.SubjectUserName"))
		e.Severity = schema.SevHigh
		e.Outcome = schema.OutcomeSuccess
	case "7045", "4697":
		e.Category = schema.CatEndpoint
		e.Action = "service_installed"
		e.Process = firstNonEmpty(winField(f, "ImagePath"), winField(f, "ServiceFileName"))
		e.SetAttr("service_name", winField(f, "ServiceName"))
		e.User = firstNonEmpty(subj, winField(f, "AccountName"))
		e.Severity = schema.SevLow
		e.Outcome = schema.OutcomeSuccess
	case "4698", "4702":
		e.Category = schema.CatEndpoint
		e.Action = "scheduled_task_created"
		e.User = subj
		e.SetAttr("task_name", winField(f, "TaskName"))
		e.Severity = schema.SevLow
	default:
		if strings.Contains(strings.ToLower(channel), "sysmon") {
			applySysmon(e, f, id)
			return
		}
		e.Category = schema.CatSystem
		e.User = firstNonEmpty(user, subj)
	}
	if lvl := pick(f, "log.level", "Severity", "Level"); lvl != "" && e.Severity == schema.SevInfo {
		e.Severity = schema.ParseSeverity(lvl)
	}
}

func isPrivilegedGroup(g string) bool {
	g = strings.ToLower(g)
	for _, p := range []string{"domain admins", "enterprise admins", "schema admins", "administrators", "account operators", "backup operators", "server operators", "dnsadmins", "group policy creator owners"} {
		if g == p {
			return true
		}
	}
	return false
}

func applySysmon(e *schema.Event, f map[string]string, id string) {
	e.Product = "Sysmon"
	e.Category = schema.CatEndpoint
	e.User = winField(f, "User")
	e.Process = winField(f, "Image")
	switch id {
	case "1":
		e.Action = "process_created"
		e.CommandLine = winField(f, "CommandLine")
		e.SetAttr("parent_process", winField(f, "ParentImage"))
		e.SetAttr("parent_command_line", winField(f, "ParentCommandLine"))
		if h := winField(f, "Hashes"); h != "" {
			for _, part := range strings.Split(h, ",") {
				if k, v, ok := strings.Cut(part, "="); ok && strings.EqualFold(k, "SHA256") {
					e.FileHash = strings.ToLower(v)
				}
			}
		}
	case "3":
		e.Action = "network_connection"
		e.Category = schema.CatNetwork
		e.SrcIP, e.SrcPort = winField(f, "SourceIp"), atou16(winField(f, "SourcePort"))
		e.DstIP, e.DstPort = winField(f, "DestinationIp"), atou16(winField(f, "DestinationPort"))
		e.Protocol = winField(f, "Protocol")
		e.DstHost = winField(f, "DestinationHostname")
	case "11":
		e.Action = "file_created"
		e.FilePath = winField(f, "TargetFilename")
	case "22":
		e.Action = "dns_query"
		e.Category = schema.CatDNS
		e.Domain = winField(f, "QueryName")
	default:
		e.Action = "sysmon_" + id
	}
	e.Outcome = schema.OutcomeSuccess
}

// ---------------------------------------------------------------------------
// Zeek (Bro) JSON logs — network metadata for NDR

func isZeek(f map[string]string) bool {
	if f["_path"] != "" && (f["uid"] != "" || f["ts"] != "") {
		return true
	}
	return f["uid"] != "" && f["id.orig_h"] != ""
}

func zeekPath(f map[string]string) string {
	if p := f["_path"]; p != "" {
		return p
	}
	switch {
	case f["query"] != "" && (f["qtype_name"] != "" || f["rcode_name"] != "" || f["trans_id"] != ""):
		return "dns"
	case f["method"] != "" && f["uri"] != "":
		return "http"
	case f["server_name"] != "" || f["ja3"] != "" || (f["version"] != "" && f["cipher"] != ""):
		return "ssl"
	case f["note"] != "":
		return "notice"
	case f["conn_state"] != "" || f["orig_bytes"] != "":
		return "conn"
	case f["fuid"] != "" && f["mime_type"] != "":
		return "files"
	case f["auth_success"] != "" || f["client"] != "" && f["server"] != "":
		return "ssh"
	}
	return "zeek"
}

func applyZeek(e *schema.Event, f map[string]string) {
	e.SourceType = "zeek"
	e.Vendor = "Zeek"
	path := zeekPath(f)
	e.Product = path
	if t, ok := parseEpochOrTime(f["ts"]); ok {
		e.Timestamp = t
	}
	e.SrcIP, e.SrcPort = f["id.orig_h"], atou16(f["id.orig_p"])
	e.DstIP, e.DstPort = f["id.resp_h"], atou16(f["id.resp_p"])
	e.Protocol = f["proto"]
	e.SetAttr("uid", f["uid"])
	e.SetAttr("community_id", f["community_id"])
	switch path {
	case "conn":
		e.Category = schema.CatNetwork
		e.Action = "allow"
		e.Application = f["service"]
		e.BytesOut, e.BytesIn = atou64(f["orig_bytes"]), atou64(f["resp_bytes"])
		e.Packets = atou64(f["orig_pkts"]) + atou64(f["resp_pkts"])
		if d, err := strconv.ParseFloat(f["duration"], 64); err == nil {
			e.DurationMs = uint64(d * 1000)
		}
		st := f["conn_state"]
		e.SetAttr("conn_state", st)
		switch st {
		case "REJ", "S0", "RSTOS0", "RSTRH", "SH", "SHR", "OTH":
			e.Outcome = schema.OutcomeFailure
		default:
			e.Outcome = schema.OutcomeSuccess
		}
	case "dns":
		e.Category = schema.CatDNS
		e.Action = "query"
		e.Domain = f["query"]
		e.SetAttr("dns_qtype", f["qtype_name"])
		e.SetAttr("dns_rcode", f["rcode_name"])
		e.SetAttr("dns_answers", f["answers"])
		if f["rcode_name"] == "NXDOMAIN" {
			e.Outcome = schema.OutcomeFailure
		} else {
			e.Outcome = schema.OutcomeSuccess
		}
	case "http":
		e.Category = schema.CatWeb
		e.Domain = f["host"]
		e.URL = "http://" + f["host"] + f["uri"]
		e.SetAttr("http_method", f["method"])
		e.SetAttr("http_status", f["status_code"])
		e.SetAttr("user_agent", f["user_agent"])
		e.BytesIn = atou64(f["response_body_len"])
		e.BytesOut = atou64(f["request_body_len"])
	case "ssl":
		e.Category = schema.CatWeb
		e.Domain = f["server_name"]
		e.Application = "tls"
		e.SetAttr("tls_version", f["version"])
		e.SetAttr("ja3", f["ja3"])
		e.SetAttr("ja3s", f["ja3s"])
		e.SetAttr("validation_status", f["validation_status"])
	case "notice":
		e.Category = schema.CatIDS
		e.Action = "alert"
		e.Signature = f["note"]
		e.Message = f["msg"]
		e.Severity = schema.SevMedium
		e.SrcIP = firstNonEmpty(e.SrcIP, f["src"])
		e.DstIP = firstNonEmpty(e.DstIP, f["dst"])
	case "ssh":
		e.Category = schema.CatAuthentication
		e.Action = "login"
		switch f["auth_success"] {
		case "true":
			e.Outcome = schema.OutcomeSuccess
		case "false":
			e.Outcome = schema.OutcomeFailure
		}
		e.SetAttr("ssh_client", f["client"])
	case "files":
		e.Category = schema.CatNetwork
		e.FileHash = firstNonEmpty(f["sha256"], f["sha1"], f["md5"])
		e.FilePath = f["filename"]
		e.SetAttr("mime_type", f["mime_type"])
	default:
		e.Category = schema.CatNetwork
	}
	for k, v := range f {
		if strings.HasPrefix(k, "id.") || zeekMapped[k] {
			continue
		}
		e.SetAttr("zeek."+k, v)
	}
}

// zeekMapped are Zeek fields already represented by first-class columns or attrs.
var zeekMapped = map[string]bool{"ts": true, "uid": true, "_path": true, "proto": true, "service": true, "duration": true,
	"orig_bytes": true, "resp_bytes": true, "orig_pkts": true, "resp_pkts": true, "conn_state": true, "query": true,
	"qtype_name": true, "rcode_name": true, "answers": true, "host": true, "uri": true, "method": true, "status_code": true,
	"user_agent": true, "server_name": true, "version": true, "ja3": true, "ja3s": true, "note": true, "msg": true,
	"src": true, "dst": true, "auth_success": true, "client": true, "sha256": true, "sha1": true, "md5": true,
	"filename": true, "mime_type": true, "community_id": true, "request_body_len": true, "response_body_len": true,
	"validation_status": true, "orig_ip_bytes": true, "resp_ip_bytes": true}

// ---------------------------------------------------------------------------
// Suricata EVE JSON — IDS alerts + protocol metadata

func applySuricata(e *schema.Event, f map[string]string) {
	e.SourceType = "suricata"
	e.Vendor = "OISF"
	e.Product = "Suricata"
	if t, ok := parseEpochOrTime(f["timestamp"]); ok {
		e.Timestamp = t
	} else if t, err := time.Parse("2006-01-02T15:04:05.999999-0700", f["timestamp"]); err == nil {
		e.Timestamp = t
	}
	e.SrcIP, e.SrcPort = f["src_ip"], atou16(f["src_port"])
	e.DstIP, e.DstPort = f["dest_ip"], atou16(f["dest_port"])
	e.Protocol = f["proto"]
	e.Application = f["app_proto"]
	e.Host = firstNonEmpty(f["host"], e.Host)
	e.SetAttr("flow_id", f["flow_id"])
	e.SetAttr("community_id", f["community_id"])
	e.SetAttr("in_iface", f["in_iface"])
	switch f["event_type"] {
	case "alert":
		e.Category = schema.CatIDS
		e.Signature = f["alert.signature"]
		e.SignatureID = f["alert.signature_id"]
		e.SetAttr("alert_category", f["alert.category"])
		e.SetAttr("mitre_technique", pick(f, "alert.metadata.mitre_technique_id"))
		e.SetAttr("mitre_tactic", pick(f, "alert.metadata.mitre_tactic_name"))
		switch f["alert.severity"] {
		case "1":
			e.Severity = schema.SevHigh
		case "2":
			e.Severity = schema.SevMedium
		default:
			e.Severity = schema.SevLow
		}
		if f["alert.action"] == "blocked" {
			e.Action = "block"
		} else {
			e.Action = "alert"
		}
		e.Domain = pick(f, "http.hostname", "tls.sni", "dns.rrname", "dns.query.0.rrname")
		e.URL = f["http.url"]
	case "flow", "netflow":
		e.Category = schema.CatNetwork
		e.Action = "allow"
		e.BytesOut = atou64(pick(f, "flow.bytes_toserver", "netflow.bytes"))
		e.BytesIn = atou64(f["flow.bytes_toclient"])
		e.Packets = atou64(pick(f, "flow.pkts_toserver", "netflow.pkts")) + atou64(f["flow.pkts_toclient"])
		if a, ok1 := parseEpochOrTime(f["flow.start"]); ok1 {
			if b, ok2 := parseEpochOrTime(f["flow.end"]); ok2 && b.After(a) {
				e.DurationMs = uint64(b.Sub(a).Milliseconds())
			}
		}
		e.SetAttr("flow_state", f["flow.state"])
	case "dns":
		e.Category = schema.CatDNS
		e.Action = "query"
		e.Domain = pick(f, "dns.rrname", "dns.queries.0.rrname")
		e.SetAttr("dns_qtype", pick(f, "dns.rrtype", "dns.queries.0.rrtype"))
		e.SetAttr("dns_rcode", f["dns.rcode"])
	case "http":
		e.Category = schema.CatWeb
		e.Domain = f["http.hostname"]
		e.URL = "http://" + f["http.hostname"] + f["http.url"]
		e.SetAttr("http_method", f["http.http_method"])
		e.SetAttr("http_status", f["http.status"])
		e.SetAttr("user_agent", f["http.http_user_agent"])
	case "tls":
		e.Category = schema.CatWeb
		e.Domain = f["tls.sni"]
		e.SetAttr("tls_version", f["tls.version"])
		e.SetAttr("ja3", f["tls.ja3.hash"])
	case "fileinfo":
		e.Category = schema.CatNetwork
		e.FilePath = f["fileinfo.filename"]
		e.FileHash = pick(f, "fileinfo.sha256", "fileinfo.md5")
	case "anomaly":
		e.Category = schema.CatIDS
		e.Signature = "anomaly: " + pick(f, "anomaly.event", "anomaly.type")
		e.Severity = schema.SevLow
	default:
		e.Category = schema.CatNetwork
	}
}

// ---------------------------------------------------------------------------
// Generic JSON (ECS-ish, our own schema, or arbitrary)

func applyGenericJSON(e *schema.Event, f map[string]string) {
	// Already normalized by a partner integration? Accept our own field names.
	if t, ok := parseEpochOrTime(pick(f, "ts", "@timestamp", "timestamp", "time", "eventTime", "event_time", "date", "created_at", "createdAt")); ok {
		e.Timestamp = t
	}
	e.SourceType = firstNonEmpty(pick(f, "source_type", "event.module", "observer.type"), e.SourceType, "json")
	e.Vendor = pick(f, "vendor", "observer.vendor")
	e.Product = pick(f, "product", "observer.product", "event.dataset")
	e.Category = pick(f, "category", "event.category")
	e.Action = normAction(pick(f, "action", "event.action"))
	e.Outcome = pick(f, "outcome", "event.outcome")
	if s := pick(f, "severity", "event.severity", "log.level", "level"); s != "" {
		if n, err := strconv.Atoi(s); err == nil && n >= 1 && n <= 5 {
			e.Severity = uint8(n)
		} else {
			e.Severity = schema.ParseSeverity(s)
		}
	}
	e.Message = pick(f, "message", "msg", "description", "event.original", "summary")
	e.SrcIP = cleanIP(pick(f, "src_ip", "source.ip", "client.ip", "srcip", "src", "sourceIPAddress", "ipAddress", "remote_addr"))
	e.DstIP = cleanIP(pick(f, "dst_ip", "destination.ip", "server.ip", "dstip", "dst"))
	e.SrcPort = atou16(pick(f, "src_port", "source.port", "client.port"))
	e.DstPort = atou16(pick(f, "dst_port", "destination.port", "server.port"))
	e.Protocol = pick(f, "protocol", "network.transport", "proto")
	e.Host = pick(f, "host", "host.name", "hostname", "computer", "device", "agent.hostname")
	e.User = pick(f, "user", "user.name", "username", "userName", "user_name", "userIdentity.userName", "userPrincipalName", "actor")
	e.URL = pick(f, "url", "url.full", "url.original")
	e.Domain = pick(f, "domain", "dns.question.name", "url.domain")
	e.FileHash = pick(f, "file_hash", "file.hash.sha256", "hash.sha256", "sha256")
	e.Process = pick(f, "process", "process.name", "process.executable")
	e.CommandLine = pick(f, "command_line", "process.command_line")
	e.Signature = pick(f, "signature", "rule.name", "threat.name", "alert.signature")
	e.BytesIn = atou64(pick(f, "bytes_in", "destination.bytes"))
	e.BytesOut = atou64(pick(f, "bytes_out", "source.bytes"))
	e.SrcCountry = pick(f, "src_country", "source.geo.country_iso_code")
	e.DstCountry = pick(f, "dst_country", "destination.geo.country_iso_code")
	if tags := pick(f, "tags"); tags != "" {
		for _, t := range strings.Split(tags, ",") {
			if t = strings.TrimSpace(t); t != "" {
				e.AddTag(t)
			}
		}
	}
	// Keep everything else as attributes (bounded).
	n := 0
	for k, v := range f {
		if n >= 200 {
			break
		}
		if len(v) > 2048 {
			v = v[:2048]
		}
		e.SetAttr(k, v)
		n++
	}
	if e.Category == "" {
		switch {
		case e.Signature != "":
			e.Category = schema.CatAlert
		case e.SrcIP != "" && e.DstIP != "":
			e.Category = schema.CatNetwork
		default:
			e.Category = schema.CatOther
		}
	}
}

// ---------------------------------------------------------------------------
// Flow records produced by the collector's NetFlow/IPFIX decoder

// FlowRecord is the JSON shape the collector emits for each decoded flow.
type FlowRecord struct {
	Start    time.Time `json:"start"`
	End      time.Time `json:"end"`
	Src      string    `json:"src"`
	Dst      string    `json:"dst"`
	SrcPort  uint16    `json:"sport"`
	DstPort  uint16    `json:"dport"`
	Proto    uint8     `json:"proto"`
	Bytes    uint64    `json:"bytes"`
	Packets  uint64    `json:"packets"`
	TCPFlags uint8     `json:"tcp_flags,omitempty"`
	InIf     uint32    `json:"in_if,omitempty"`
	OutIf    uint32    `json:"out_if,omitempty"`
	SrcAS    uint32    `json:"src_as,omitempty"`
	DstAS    uint32    `json:"dst_as,omitempty"`
	Exporter string    `json:"exporter"`
	Version  uint16    `json:"version"`
	// RevBytes/RevPackets are set for bidirectional IPFIX (RFC 5103) records.
	RevBytes   uint64 `json:"rev_bytes,omitempty"`
	RevPackets uint64 `json:"rev_packets,omitempty"`
}

func parseFlowJSON(e *schema.Event, raw string) {
	var fr FlowRecord
	if err := json.Unmarshal([]byte(raw), &fr); err != nil {
		e.AddTag("parse_error")
		e.Message = raw
		return
	}
	e.SourceType = "netflow"
	e.Vendor = "NetFlow"
	e.Product = "v" + strconv.Itoa(int(fr.Version))
	if fr.Version == 10 {
		e.Product = "IPFIX"
	}
	e.Category = schema.CatNetwork
	e.Action = "allow"
	e.Outcome = schema.OutcomeSuccess
	e.Timestamp = fr.Start
	if fr.End.After(fr.Start) {
		e.DurationMs = uint64(fr.End.Sub(fr.Start).Milliseconds())
	}
	e.SrcIP, e.DstIP = fr.Src, fr.Dst
	e.SrcPort, e.DstPort = fr.SrcPort, fr.DstPort
	e.Protocol = strconv.Itoa(int(fr.Proto))
	e.BytesOut = fr.Bytes
	e.BytesIn = fr.RevBytes
	e.Packets = fr.Packets + fr.RevPackets
	e.Host = fr.Exporter
	if fr.TCPFlags != 0 {
		e.SetAttr("tcp_flags", strconv.Itoa(int(fr.TCPFlags)))
		// SYN without ACK and no payload ≈ unanswered connection attempt.
		if fr.Proto == 6 && fr.TCPFlags&0x12 == 0x02 && fr.Packets <= 2 {
			e.Outcome = schema.OutcomeFailure
		}
	}
	if fr.InIf != 0 {
		e.SetAttr("in_if", strconv.Itoa(int(fr.InIf)))
	}
	if fr.OutIf != 0 {
		e.SetAttr("out_if", strconv.Itoa(int(fr.OutIf)))
	}
	if fr.SrcAS != 0 {
		e.SetAttr("src_as", strconv.Itoa(int(fr.SrcAS)))
	}
	if fr.DstAS != 0 {
		e.SetAttr("dst_as", strconv.Itoa(int(fr.DstAS)))
	}
	e.Message = "flow " + fr.Src + ":" + strconv.Itoa(int(fr.SrcPort)) + " -> " + fr.Dst + ":" + strconv.Itoa(int(fr.DstPort))
}
