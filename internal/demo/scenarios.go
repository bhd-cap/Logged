package demo

import (
	"fmt"
	"strings"
	"time"

	"github.com/bhd-cap/logged/internal/schema"
)

// scenarios schedules attack stories during backfill and repeats some live.
type scenarios struct {
	start    time.Time
	lastLive map[string]time.Time
	step     map[string]int
}

func newScenarios(start time.Time) *scenarios {
	return &scenarios{start: start, lastLive: map[string]time.Time{}, step: map[string]int{}}
}

func tenant(id string) *Tenant {
	for i := range Tenants {
		if Tenants[i].ID == id {
			return &Tenants[i]
		}
	}
	return nil
}

// at injects scenario events for minute t of the backfill.
func (s *scenarios) at(g *Generator, b *batch, t time.Time) {
	now := time.Now().UTC()
	ago := now.Sub(t)
	within := func(target, width time.Duration) bool { return ago <= target && ago > target-width }

	rb, slg, hl := tenant("riverbend-health"), tenant("summit-legal"), tenant("harbor-logistics")

	// 1. Riverbend: SSH brute force → success on rb-sftp01 → Cobalt Strike (SentinelOne) → beaconing to C2 (~26h ago)
	if within(26*time.Hour, 5*time.Minute) {
		g.sshBrute(b, rb, t, "203.0.113.9", "rb-sftp01", ago <= 26*time.Hour-4*time.Minute)
	}
	if within(25*time.Hour+30*time.Minute, time.Minute) {
		g.s1Threat(b, rb, t, "rb-sftp01", "Cobalt Strike Beacon (loader.dll)", "malicious", "not_mitigated", "site-rb-001")
	}
	if ago <= 25*time.Hour+20*time.Minute && ago > 24*time.Hour+40*time.Minute {
		g.beacon(b, rb, t, "rb-sftp01")
	}
	// 2. Summit: phishing to j.alvarez → risky sign-in from Nigeria + impossible travel → password spray (~9h ago)
	if within(9*time.Hour+30*time.Minute, time.Minute) {
		g.harmony(b, slg, t, "phishing")
		b.evs[slg.ID][len(b.evs[slg.ID])-1].User = "j.alvarez@" + slg.Domain
	}
	if within(9*time.Hour, time.Minute) {
		g.entra(b, slg, t, "j.alvarez", "192.0.2.14", slg.Lat, slg.Lon, true)
		g.entra(b, slg, t.Add(40*time.Second), "j.alvarez", "198.51.100.23", 9.06, 7.49, false)
		last := &b.evs[slg.ID][len(b.evs[slg.ID])-1]
		last.Attrs["risk_level"] = "high"
		last.Timestamp = t.Add(35 * time.Minute)
		b.evs[slg.ID][len(b.evs[slg.ID])-2].Timestamp = t
		b.evs[slg.ID][len(b.evs[slg.ID])-2].SrcIP = "192.0.2.14"
	}
	if within(7*time.Hour, 3*time.Minute) {
		g.spray(b, slg, t, "198.51.100.77")
	}
	// 3. Harbor: recon → lateral movement → Huntress critical → shadow copy deletion (ransomware precursor, ~3h ago)
	if within(3*time.Hour+20*time.Minute, 2*time.Minute) {
		g.portScan(b, hl, t, "HL-OFF-19", "hl-file01")
	}
	if within(3*time.Hour+10*time.Minute, 2*time.Minute) {
		g.lateral(b, hl, t, "HL-OFF-19")
	}
	if within(3*time.Hour, time.Minute) {
		g.huntress(b, hl, t, "HL-OFF-19", "critical", "CRITICAL - Incident on HL-OFF-19 (Harbor Logistics): ransomware precursor — shadow copy deletion")
		g.vssDelete(b, hl, t.Add(30*time.Second), "HL-OFF-19", "o.ferreira")
	}
	// 4. Riverbend: DNS tunneling from a nurse workstation (~5h ago)
	if within(5*time.Hour, 2*time.Minute) {
		g.dnsTunnel(b, rb, t, "RB-NURSE-07", 25)
	}
	// 5. Summit: data exfiltration from the file server (~2h ago)
	if within(2*time.Hour, time.Minute) {
		g.exfil(b, slg, t, "slg-file01")
	}
	// 6. Harbor: inbound RDP exposure + intel hit (~50h ago); privileged group change (~30h ago)
	if within(50*time.Hour, time.Minute) {
		g.firewall(b, hl, t, "192.0.2.201", 51515, hl.PublicIP, 3389, "tcp", "allow", "ms-rdp", 4000, 90000, "")
	}
	if within(30*time.Hour, time.Minute) {
		g.groupAdd(b, rb, t, "t.hale", "svc_backup", "Domain Admins")
	}
	// 7. Riverbend: IDS exploit attempt blocked at the edge (~60h ago) and a few more vendor alerts across the week
	if within(60*time.Hour, time.Minute) {
		g.cpIPS(b, rb, t, "203.0.113.45", "10.10.1.40", "Apache Log4j Remote Code Execution (CVE-2021-44228)", "Prevent")
	}
	if within(100*time.Hour, time.Minute) {
		g.huntress(b, slg, t, "SLG-LT-009", "high", "HIGH - Incident on SLG-LT-009 (Summit Legal Group): malicious persistence (scheduled task)")
	}
	if within(130*time.Hour, time.Minute) {
		g.s1Threat(b, hl, t, "HL-DISP-02", "PUP.Optional.BrowserAssistant", "suspicious", "mitigated", "site-hl-004")
	}
}

// live repeats lighter scenarios so the dashboard keeps moving.
func (s *scenarios) live(g *Generator, b *batch, now time.Time) {
	every := func(name string, d time.Duration) bool {
		if now.Sub(s.lastLive[name]) >= d {
			s.lastLive[name] = now
			return true
		}
		return false
	}
	rb, slg, hl := tenant("riverbend-health"), tenant("summit-legal"), tenant("harbor-logistics")
	if every("scan", 9*time.Minute) {
		h := hostile[int(now.Unix())%len(hostile)]
		for i := 0; i < 30; i++ {
			g.firewall(b, rb, now.Add(time.Duration(i)*200*time.Millisecond), h.ip, 40000, rb.PublicIP, uint16(20+i*37), "tcp", "deny", "", 60, 0, "")
		}
	}
	if every("ssh", 23*time.Minute) {
		h := hostile[int(now.Unix()/7)%len(hostile)]
		for i := 0; i < 22; i++ {
			g.sshLine(b, hl, now.Add(time.Duration(i)*time.Second), h.ip, "hl-wms01", []string{"root", "admin", "ubuntu", "oracle", "test"}[i%5], false)
		}
	}
	if every("phish", 37*time.Minute) {
		g.harmony(b, slg, now, "phishing-quarantined")
	}
	if every("ids", 13*time.Minute) {
		g.suricata(b, rb, now, "10.10.2.55", "203.0.113.120", "ET POLICY Possible Remote Desktop Tool (AnyDesk) Outbound", 2)
	}
	if s.step["beacon-live"] < 40 && every("beacon-live", time.Minute) {
		s.step["beacon-live"]++
		g.beaconOnce(b, hl, now, "HL-DISP-01", "198.51.100.150", 8443)
	}
}

func (g *Generator) sshLine(b *batch, t *Tenant, ts time.Time, src, host, user string, ok bool) {
	msg := fmt.Sprintf("Failed password for invalid user %s from %s port %d ssh2", user, src, 30000+g.r.Intn(30000))
	if ok {
		msg = fmt.Sprintf("Accepted password for %s from %s port %d ssh2", user, src, 30000+g.r.Intn(30000))
	} else if user == "root" {
		msg = fmt.Sprintf("Failed password for root from %s port %d ssh2", src, 30000+g.r.Intn(30000))
	}
	line := fmt.Sprintf("<38>%s %s sshd[%d]: %s", ts.Format("Jan _2 15:04:05"), host, 1000+g.r.Intn(30000), msg)
	b.raw(t.ID, ts, g.hostIP(t, host), "syslog-udp", "", line)
}

func (g *Generator) sshBrute(b *batch, t *Tenant, at time.Time, src, host string, success bool) {
	for i := 0; i < 14; i++ {
		g.sshLine(b, t, at.Add(time.Duration(i*4)*time.Second), src, host, "root", false)
	}
	if success {
		g.sshLine(b, t, at.Add(58*time.Second), src, host, "root", true)
	}
}

func (g *Generator) s1Threat(b *batch, t *Tenant, ts time.Time, host, name, conf, mit, site string) {
	sev := schema.SevHigh
	if mit == "not_mitigated" {
		sev = schema.SevCritical
	}
	if conf == "suspicious" {
		sev = schema.SevMedium
	}
	b.ev(t.ID, schema.Event{Timestamp: ts, SourceType: "sentinelone", Vendor: "SentinelOne", Product: "Singularity", Category: schema.CatAlert, Action: "alert",
		Host: host, SrcIP: g.hostIP(t, host), User: "root", Signature: name, Severity: sev,
		FileHash: map[bool]string{true: "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08", false: "3a7bd3e2360a3d29eea436fcfb7e44c735d117c42d1c1835420b6b9942dd4f1b"}[strings.HasPrefix(name, "Cobalt")],
		FilePath: map[bool]string{true: "/tmp/.cache/loader.so", false: `C:\Users\Public\BrowserAssistant\ba.exe`}[strings.HasPrefix(name, "Cobalt")],
		Message:  "Malware " + name + " (" + conf + ", " + mit + ")",
		Attrs: map[string]string{"alert_id": schema.NewID()[:8], "mitigation_status": mit, "confidence": conf, "classification": "Malware",
			"mitre_tactic": "Command And Control,Execution", "mitre_technique": "T1071,T1059", "org_id": site}})
}

func (g *Generator) beaconOnce(b *batch, t *Tenant, ts time.Time, host, dst string, port uint16) {
	line := fmt.Sprintf(`{"_path":"conn","ts":%.3f,"uid":"B%x","id.orig_h":"%s","id.orig_p":%d,"id.resp_h":"%s","id.resp_p":%d,"proto":"tcp","service":"ssl","duration":0.4,"orig_bytes":%d,"resp_bytes":%d,"conn_state":"SF","orig_pkts":6,"resp_pkts":5}`,
		float64(ts.UnixMilli())/1000, g.r.Int63(), g.hostIP(t, host), 50000+g.r.Intn(10000), dst, port, 300+g.r.Intn(40), 800+g.r.Intn(60))
	b.raw(t.ID, ts, t.Net+".0.250", "file", "json", line)
}

func (g *Generator) beacon(b *batch, t *Tenant, at time.Time, host string) {
	ts := at.Add(time.Duration(g.r.Intn(1500)) * time.Millisecond)
	g.beaconOnce(b, t, ts, host, c2IP, 443)
	if g.r.Float64() < 0.3 {
		line := fmt.Sprintf(`{"_path":"dns","ts":%.3f,"uid":"Q%x","id.orig_h":"%s","id.orig_p":53111,"id.resp_h":"%s.0.53","id.resp_p":53,"proto":"udp","query":"%s","qtype_name":"A","rcode_name":"NOERROR","answers":["%s"]}`,
			float64(ts.UnixMilli())/1000, g.r.Int63(), g.hostIP(t, host), t.Net, c2Domain, c2IP)
		b.raw(t.ID, ts, t.Net+".0.250", "file", "json", line)
	}
}

func (g *Generator) spray(b *batch, t *Tenant, at time.Time, src string) {
	for i, u := range append(t.Users, "reception", "billing", "it.helpdesk", "scanner", "hr") {
		e := schema.Event{Timestamp: at.Add(time.Duration(i*7) * time.Second), SourceType: "entra_id", Vendor: "Microsoft", Product: "Entra ID",
			Category: schema.CatAuthentication, Action: "login", Outcome: schema.OutcomeFailure, Severity: schema.SevLow, User: u + "@" + t.Domain,
			SrcIP: src, Application: "Office 365 Exchange Online", Message: "Sign-in failed: Invalid username or password",
			Attrs: map[string]string{"result_code": "50126", "client_app": "Authenticated SMTP", "failure_reason": "Invalid username or password"}}
		b.ev(t.ID, e)
	}
}

func (g *Generator) portScan(b *batch, t *Tenant, at time.Time, srcHost, dstHost string) {
	for i := 0; i < 40; i++ {
		ts := at.Add(time.Duration(i*900) * time.Millisecond)
		g.firewall(b, t, ts, g.hostIP(t, srcHost), 51000, g.hostIP(t, dstHost), uint16(1+i*53%1024), "tcp", "deny", "", 60, 0, "")
	}
}

func (g *Generator) lateral(b *batch, t *Tenant, at time.Time, srcHost string) {
	for i := 0; i < 22; i++ {
		ts := at.Add(time.Duration(i*2) * time.Second)
		dst := fmt.Sprintf("%s.2.%d", t.Net, 30+i)
		line := fmt.Sprintf(`{"_path":"conn","ts":%.3f,"uid":"L%x","id.orig_h":"%s","id.orig_p":%d,"id.resp_h":"%s","id.resp_p":445,"proto":"tcp","service":"smb","duration":1.1,"orig_bytes":4200,"resp_bytes":3900,"conn_state":"SF","orig_pkts":12,"resp_pkts":10}`,
			float64(ts.UnixMilli())/1000, g.r.Int63(), g.hostIP(t, srcHost), 50000+i, dst)
		b.raw(t.ID, ts, t.Net+".0.250", "file", "json", line)
	}
}

func (g *Generator) huntress(b *batch, t *Tenant, ts time.Time, host, sev, subject string) {
	s := map[string]uint8{"critical": schema.SevCritical, "high": schema.SevHigh, "low": schema.SevLow}[sev]
	b.ev(t.ID, schema.Event{Timestamp: ts, SourceType: "huntress", Vendor: "Huntress", Product: "Huntress Windows", Category: schema.CatAlert, Action: "alert",
		Host: host, SrcIP: g.hostIP(t, host), Signature: subject, Message: "Huntress SOC: " + strings.SplitN(subject, ": ", 2)[len(strings.SplitN(subject, ": ", 2))-1] + ". Host isolation recommended.",
		Severity: s, Attrs: map[string]string{"alert_id": schema.NewID()[:8], "status": "sent", "platform": "windows", "indicator_types": "process_detections,footholds"}})
}

func (g *Generator) vssDelete(b *batch, t *Tenant, ts time.Time, host, user string) {
	line := fmt.Sprintf(`{"@timestamp":"%s","winlog":{"event_id":4688,"channel":"Security","computer_name":"%s.%s","event_data":{"SubjectUserName":"%s","NewProcessName":"C:\\Windows\\System32\\vssadmin.exe","CommandLine":"vssadmin.exe Delete Shadows /All /Quiet","ParentProcessName":"C:\\Windows\\System32\\cmd.exe"}},"message":"A new process has been created."}`,
		ts.Format(time.RFC3339Nano), host, t.Domain, user)
	b.raw(t.ID, ts, g.hostIP(t, host), "http", "json", line)
}

func (g *Generator) dnsTunnel(b *batch, t *Tenant, at time.Time, host string, n int) {
	const alpha = "abcdefghijklmnopqrstuvwxyz234567"
	for i := 0; i < n*2; i++ {
		var sb strings.Builder
		for j := 0; j < 44; j++ {
			sb.WriteByte(alpha[g.r.Intn(len(alpha))])
		}
		ts := at.Add(time.Duration(i*2) * time.Second)
		line := fmt.Sprintf(`{"_path":"dns","ts":%.3f,"uid":"T%x","id.orig_h":"%s","id.orig_p":%d,"id.resp_h":"%s.0.53","id.resp_p":53,"proto":"udp","query":"%s.x1.sync-updates.example","qtype_name":"TXT","rcode_name":"NOERROR"}`,
			float64(ts.UnixMilli())/1000, g.r.Int63(), g.hostIP(t, host), 40000+i, t.Net, sb.String())
		b.raw(t.ID, ts, t.Net+".0.250", "file", "json", line)
	}
}

func (g *Generator) exfil(b *batch, t *Tenant, at time.Time, host string) {
	for i := 0; i < 6; i++ {
		ts := at.Add(time.Duration(i*9) * time.Second)
		g.firewall(b, t, ts, g.hostIP(t, host), uint16(52000+i), exfilIP, 443, "tcp", "allow", "Mega", 900_000_000, 40_000, "svc_backup")
	}
}

func (g *Generator) groupAdd(b *batch, t *Tenant, ts time.Time, actor, member, group string) {
	line := fmt.Sprintf(`{"@timestamp":"%s","winlog":{"event_id":4728,"channel":"Security","computer_name":"%s.%s","event_data":{"SubjectUserName":"%s","TargetUserName":"%s","MemberName":"CN=%s,OU=Service Accounts,DC=riverbend,DC=demo"}},"message":"A member was added to a security-enabled global group."}`,
		ts.Format(time.RFC3339Nano), t.Servers[0], t.Domain, actor, group, member)
	b.raw(t.ID, ts, g.hostIP(t, t.Servers[0]), "http", "json", line)
}

func (g *Generator) cpIPS(b *batch, t *Tenant, ts time.Time, src, dst, protection, action string) {
	line := fmt.Sprintf(`<134>1 %s %s CheckPoint 4152 - [action:"%s"; ifdir:"inbound"; origin:"%s.0.1"; product:"IPS"; proto:"6"; s_port:"41022"; service:"8443"; src:"%s"; dst:"%s"; protection_name:"%s"; severity:"Critical"; confidence_level:"High"; attack:"%s"]`,
		ts.Format(time.RFC3339), t.FWName, action, t.Net, src, dst, protection, protection)
	b.raw(t.ID, ts, t.Net+".0.1", "syslog-udp", "", line)
}

func (g *Generator) suricata(b *batch, t *Tenant, ts time.Time, src, dst, sig string, sev int) {
	line := fmt.Sprintf(`{"timestamp":"%s","flow_id":%d,"in_iface":"eth1","event_type":"alert","src_ip":"%s","src_port":%d,"dest_ip":"%s","dest_port":443,"proto":"TCP","alert":{"action":"allowed","gid":1,"signature_id":%d,"rev":3,"signature":"%s","category":"Potential Corporate Privacy Violation","severity":%d}}`,
		ts.Format("2006-01-02T15:04:05.000000-0700"), g.r.Int63(), src, 50000+g.r.Intn(10000), dst, 2030000+g.r.Intn(9999), sig, sev)
	b.raw(t.ID, ts, t.Net+".0.250", "file", "json", line)
}
