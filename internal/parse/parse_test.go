package parse

import (
	"testing"
	"time"

	"github.com/bhd-cap/logged/internal/schema"
)

var now = time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)

func parse(t *testing.T, raw string, hint ...string) schema.Event {
	t.Helper()
	p := New()
	r := schema.RawEvent{ReceivedAt: now, Raw: raw, SourceIP: "192.0.2.1"}
	if len(hint) > 0 {
		r.SourceType = hint[0]
	}
	return p.Parse(r)
}

func TestSyslog5424(t *testing.T) {
	s := ParseSyslog(`<34>1 2026-12-18T11:59:01.003Z mymachine.example.com su - ID47 [exampleSDID@32473 iut="3" eventSource="App"] 'su root' failed`, now, nil)
	if !s.RFC5424 || s.Hostname != "mymachine.example.com" || s.AppName != "su" || s.MsgID != "ID47" {
		t.Fatalf("bad header: %+v", s)
	}
	if s.SD == "" || s.Message != "'su root' failed" {
		t.Fatalf("bad sd/msg: %q / %q", s.SD, s.Message)
	}
	if s.Facility != 4 || s.Severity != 2 {
		t.Fatalf("pri: %d %d", s.Facility, s.Severity)
	}
}

func TestSyslog3164(t *testing.T) {
	s := ParseSyslog(`<38>Dec  18 11:58:59 web01 sshd[2211]: Failed password for root from 203.0.113.9 port 51122 ssh2`, now, nil)
	if s.Hostname != "web01" || s.AppName != "sshd" || s.ProcID != "2211" {
		t.Fatalf("bad: %+v", s)
	}
	if s.Time.Day() != 18 || s.Time.Year() != 2026 {
		t.Fatalf("time %v", s.Time)
	}
	// Year rollover: a December message received in January belongs to last year.
	jan := time.Date(2027, 1, 1, 0, 1, 0, 0, time.UTC)
	s = ParseSyslog(`<38>Dec 31 23:59:00 web01 app: hi`, jan, nil)
	if s.Time.Year() != 2026 {
		t.Fatalf("rollover year %d", s.Time.Year())
	}
}

func TestSSH(t *testing.T) {
	e := parse(t, `<38>Dec 18 11:58:59 web01 sshd[2211]: Failed password for invalid user admin from 203.0.113.9 port 51122 ssh2`)
	if e.Category != schema.CatAuthentication || e.Outcome != schema.OutcomeFailure || e.User != "admin" || e.SrcIP != "203.0.113.9" || e.SourceType != "linux" {
		t.Fatalf("%+v", e)
	}
	e = parse(t, `<38>Dec 18 11:58:59 web01 sshd[2211]: Accepted publickey for deploy from 10.1.2.3 port 40000 ssh2`)
	if e.Outcome != schema.OutcomeSuccess || e.User != "deploy" || e.Host != "web01" {
		t.Fatalf("%+v", e)
	}
}

func TestCheckPointSyslogFormat(t *testing.T) {
	raw := `<134>1 2026-12-18T11:50:00Z gw-hq CheckPoint 12345 - [action:"Drop"; flags:"411908"; ifdir:"inbound"; ifname:"eth1"; origin:"10.0.0.1"; originsicname:"CN=gw-hq,O=mgmt"; product:"VPN-1 & FireWall-1"; proto:"6"; s_port:"51515"; service:"3389"; src:"198.51.100.20"; dst:"10.0.5.10"; rule_name:"Cleanup rule"]`
	e := parse(t, raw)
	if e.SourceType != "checkpoint" || e.Action != "deny" || e.SrcIP != "198.51.100.20" || e.DstPort != 3389 || e.Protocol != "tcp" {
		t.Fatalf("%+v", e)
	}
	if e.Category != schema.CatNetwork || e.Direction != schema.DirInbound || e.RuleName != "Cleanup rule" {
		t.Fatalf("cat/dir %s %s %s", e.Category, e.Direction, e.RuleName)
	}
}

func TestCheckPointIPSCEF(t *testing.T) {
	raw := `<134>Dec 18 11:50:00 gw-hq CEF:0|Check Point|SmartDefense|Check Point|Log|Exploit Attempt|8|act=Prevent src=203.0.113.50 dst=10.0.5.10 spt=4444 dpt=445 proto=6 product=IPS protection_name=Microsoft SMB RCE (MS17-010) severity=Critical`
	e := parse(t, raw)
	if e.SourceType != "checkpoint" || e.Category != schema.CatIDS || e.Signature != "Microsoft SMB RCE (MS17-010)" {
		t.Fatalf("%+v", e)
	}
	if e.Action != "block" || e.Severity < schema.SevHigh {
		t.Fatalf("action %s sev %d", e.Action, e.Severity)
	}
}

func TestFortinetTraffic(t *testing.T) {
	raw := `<189>date=2026-12-18 time=11:45:00 devname="FGT-HQ" devid="FG100F" logid="0000000013" type="traffic" subtype="forward" level="notice" vd="root" srcip=10.0.1.20 srcport=55555 srcintf="lan" dstip=93.184.216.34 dstport=443 dstintf="wan1" proto=6 action="accept" policyid=5 policyname="LAN-out" service="HTTPS" sentbyte=1200 rcvdbyte=50000 dstcountry="United States" user="jdoe"`
	e := parse(t, raw)
	if e.SourceType != "fortinet" || e.Action != "allow" || e.BytesIn != 50000 || e.User != "jdoe" || e.Host != "FGT-HQ" {
		t.Fatalf("%+v", e)
	}
	if e.Direction != schema.DirOutbound || e.DstCountry != "US" || e.Timestamp.Hour() != 11 {
		t.Fatalf("dir %s country %s ts %v", e.Direction, e.DstCountry, e.Timestamp)
	}
}

func TestFortinetIPSAndLogin(t *testing.T) {
	e := parse(t, `<185>date=2026-12-18 time=11:45:00 devname="FGT-HQ" type="utm" subtype="ips" level="alert" srcip=203.0.113.5 dstip=10.0.1.5 srcport=1 dstport=80 proto=6 action="dropped" attack="Apache.Log4j.Error.Log.Remote.Code.Execution" severity="critical" attackid=51006`)
	if e.Category != schema.CatIDS || e.Signature == "" || e.Action != "block" || e.Severity != schema.SevCritical {
		t.Fatalf("%+v", e)
	}
	e = parse(t, `<185>date=2026-12-18 time=11:45:00 devname="FGT-HQ" logid="0100032002" type="event" subtype="system" level="alert" logdesc="Admin login failed" user="admin" ui="https(198.51.100.7)" srcip=198.51.100.7 action="login" status="failed" reason="name_invalid"`)
	if e.Category != schema.CatAuthentication || e.Outcome != schema.OutcomeFailure || e.SrcIP != "198.51.100.7" {
		t.Fatalf("%+v", e)
	}
}

func TestCiscoASA(t *testing.T) {
	e := parse(t, `<164>Dec 18 2026 11:40:01: %ASA-4-106023: Deny tcp src outside:198.51.100.77/61000 dst inside:10.10.10.10/22 by access-group "outside_access_in" [0x0, 0x0]`)
	if e.SourceType != "cisco_asa" || e.Action != "deny" || e.SrcIP != "198.51.100.77" || e.DstPort != 22 || e.RuleName != "outside_access_in" {
		t.Fatalf("%+v", e)
	}
	e = parse(t, `<166>Dec 18 2026 11:40:01: %ASA-6-302013: Built outbound TCP connection 123456 for outside:93.184.216.34/443 (93.184.216.34/443) to inside:10.0.0.5/50000 (203.0.113.1/50000)`)
	if e.SrcIP != "10.0.0.5" || e.DstIP != "93.184.216.34" || e.DstPort != 443 || e.Action != "allow" {
		t.Fatalf("%+v", e)
	}
	e = parse(t, `<166>Dec 18 2026 11:40:01: %ASA-6-113005: AAA user authentication Rejected : reason = AAA failure : server = 10.1.1.1 : user = bob : user IP = 203.0.113.44`)
	if e.Category != schema.CatAuthentication || e.Outcome != schema.OutcomeFailure || e.User != "bob" || e.SrcIP != "203.0.113.44" {
		t.Fatalf("%+v", e)
	}
	e = parse(t, `<166>Dec 18 2026 11:40:01: %ASA-6-302014: Teardown TCP connection 1 for outside:1.1.1.1/443 to inside:10.0.0.5/50000 duration 0:01:05 bytes 12345 TCP FINs`)
	if e.DurationMs != 65000 || e.BytesOut != 12345 {
		t.Fatalf("%+v", e)
	}
}

func TestPaloAltoTraffic(t *testing.T) {
	raw := `<14>Dec 18 11:30:00 PA-VM 1,2026/12/18 11:30:00,012345678901,TRAFFIC,end,2561,2026/12/18 11:30:00,10.0.0.50,8.8.8.8,203.0.113.2,8.8.8.8,allow-dns,corp\alice,,dns,vsys1,trust,untrust,ethernet1/2,ethernet1/1,default,,1234,1,53000,53,40000,53,0x400000,udp,allow,180,80,100,2,2026/12/18 11:29:59,0,any,,123,0x0,10.0.0.0-10.255.255.255,United States,,1,1`
	e := parse(t, raw)
	if e.SourceType != "paloalto" || e.SrcIP != "10.0.0.50" || e.DstPort != 53 || e.User != `corp\alice` || e.Application != "dns" {
		t.Fatalf("%+v", e)
	}
	if e.BytesOut != 80 || e.BytesIn != 100 || e.DstCountry != "US" || e.Protocol != "udp" {
		t.Fatalf("bytes %d %d country %q", e.BytesOut, e.BytesIn, e.DstCountry)
	}
}

func TestPaloAltoThreat(t *testing.T) {
	raw := `<14>Dec 18 11:30:00 PA-VM 1,2026/12/18 11:30:00,012345678901,THREAT,vulnerability,2561,2026/12/18 11:30:00,203.0.113.9,10.0.0.80,0.0.0.0,0.0.0.0,inbound-web,,,web-browsing,vsys1,untrust,dmz,ethernet1/1,ethernet1/3,default,,99,1,4444,80,0,0,0x2000,tcp,reset-both,"/cgi-bin/x",Apache Struts RCE(33340),any,critical,client-to-server,1,0x0,Netherlands,10.0.0.0-10.255.255.255`
	e := parse(t, raw)
	if e.Category != schema.CatIDS || e.Signature != "Apache Struts RCE" || e.SignatureID != "33340" || e.Severity != schema.SevCritical || e.Action != "block" {
		t.Fatalf("%+v", e)
	}
}

func TestSonicWall(t *testing.T) {
	raw := `<134>id=firewall sn=0017C5AAAAAA time="2026-12-18 11:20:00 UTC" fw=203.0.113.1 pri=1 c=32 m=82 msg="IPS Prevention Alert: WEB-ATTACKS Cmd Shell" sid=1234 ipscat=WEB-ATTACKS src=198.51.100.3:4000:X1 dst=10.0.0.9:80:X0 proto=tcp/http fw_action="drop"`
	e := parse(t, raw)
	if e.SourceType != "sonicwall" || e.Category != schema.CatIDS || e.SrcIP != "198.51.100.3" || e.DstPort != 80 || e.Action != "deny" {
		t.Fatalf("%+v", e)
	}
}

func TestMeraki(t *testing.T) {
	e := parse(t, `<134>1 1766058000.342705328 MX84 flows src=192.168.1.186 dst=8.8.8.8 mac=58:1F:AA:CE:61:F2 protocol=udp sport=55719 dport=53 pattern: deny all`)
	if e.SourceType != "meraki" || e.Action != "deny" || e.SrcIP != "192.168.1.186" || e.DstPort != 53 {
		t.Fatalf("%+v", e)
	}
}

func TestPfSense(t *testing.T) {
	e := parse(t, `<134>Dec 18 11:10:00 fw filterlog[123]: 5,,,1000000103,igb0,match,block,in,4,0x0,,64,0,0,DF,6,tcp,60,198.51.100.9,10.0.0.1,51234,22,0,S,1,,64240,,mss`)
	if e.SourceType != "pfsense" || e.Action != "deny" || e.SrcIP != "198.51.100.9" || e.DstPort != 22 {
		t.Fatalf("%+v", e)
	}
}

func TestWindows4625(t *testing.T) {
	raw := `{"@timestamp":"2026-12-18T11:00:00.000Z","event":{"code":"4625"},"winlog":{"event_id":4625,"channel":"Security","computer_name":"DC01.corp.local","event_data":{"TargetUserName":"jdoe","TargetDomainName":"CORP","IpAddress":"10.0.0.55","LogonType":"3","WorkstationName":"WS01","Status":"0xc000006d"}},"message":"An account failed to log on."}`
	e := parse(t, raw)
	if e.SourceType != "windows" || e.Outcome != schema.OutcomeFailure || e.User != "jdoe" || e.SrcIP != "10.0.0.55" || e.Host != "DC01.corp.local" {
		t.Fatalf("%+v", e)
	}
	if e.Attrs["logon_type"] != "3" {
		t.Fatalf("attrs %+v", e.Attrs)
	}
}

func TestWindowsGroupAdd(t *testing.T) {
	raw := `{"EventTime":"2026-12-18 11:00:00","Hostname":"DC01","EventID":4728,"Channel":"Security","SubjectUserName":"it-admin","TargetUserName":"Domain Admins","MemberName":"CN=Mallory,OU=Users,DC=corp,DC=local"}`
	e := parse(t, raw)
	if e.Category != schema.CatIAM || e.Action != "group_member_added" || e.TargetUser != "Mallory" || !e.HasTag("privileged_group") {
		t.Fatalf("%+v", e)
	}
}

func TestZeekConnAndDNS(t *testing.T) {
	e := parse(t, `{"_path":"conn","ts":1766055600.5,"uid":"CAbc","id.orig_h":"10.0.0.5","id.orig_p":50000,"id.resp_h":"203.0.113.80","id.resp_p":8443,"proto":"tcp","service":"ssl","duration":12.5,"orig_bytes":3000,"resp_bytes":900000,"conn_state":"SF","orig_pkts":30,"resp_pkts":700}`)
	if e.SourceType != "zeek" || e.Category != schema.CatNetwork || e.BytesIn != 900000 || e.DurationMs != 12500 || e.Direction != schema.DirOutbound {
		t.Fatalf("%+v", e)
	}
	e = parse(t, `{"ts":1766055600.5,"uid":"CAbd","id.orig_h":"10.0.0.5","id.orig_p":5353,"id.resp_h":"10.0.0.1","id.resp_p":53,"proto":"udp","query":"aGVsbG8.evil.example","qtype_name":"TXT","rcode_name":"NOERROR"}`)
	if e.Category != schema.CatDNS || e.Domain != "aGVsbG8.evil.example" {
		t.Fatalf("%+v", e)
	}
}

func TestSuricataAlert(t *testing.T) {
	raw := `{"timestamp":"2026-12-18T11:00:00.000000+0000","flow_id":1,"in_iface":"eth0","event_type":"alert","src_ip":"10.0.0.5","src_port":49000,"dest_ip":"203.0.113.66","dest_port":80,"proto":"TCP","alert":{"action":"allowed","gid":1,"signature_id":2024217,"rev":2,"signature":"ET MALWARE Cobalt Strike Beacon","category":"A Network Trojan was detected","severity":1,"metadata":{"mitre_technique_id":["T1071"]}},"http":{"hostname":"cdn.bad.example","url":"/pixel.gif"}}`
	e := parse(t, raw)
	if e.SourceType != "suricata" || e.Category != schema.CatIDS || e.Severity != schema.SevHigh || e.Signature != "ET MALWARE Cobalt Strike Beacon" {
		t.Fatalf("%+v", e)
	}
	if e.Attrs["mitre_technique"] != "T1071" || e.Domain != "cdn.bad.example" {
		t.Fatalf("attrs %+v", e.Attrs)
	}
}

func TestFlowRecord(t *testing.T) {
	r := schema.RawEvent{ReceivedAt: now, Format: "flow", Raw: `{"start":"2026-12-18T11:59:00Z","end":"2026-12-18T11:59:30Z","src":"10.0.0.9","dst":"198.51.100.1","sport":40000,"dport":443,"proto":6,"bytes":5000,"packets":12,"exporter":"10.0.0.1","version":9}`}
	e := New().Parse(r)
	if e.SourceType != "netflow" || e.Protocol != "tcp" || e.BytesOut != 5000 || e.DurationMs != 30000 {
		t.Fatalf("%+v", e)
	}
}

func TestDNSText(t *testing.T) {
	e := parse(t, `<30>Dec 18 11:00:00 ns1 named[800]: client @0x7f 10.0.0.44#53211 (www.example.com): query: www.example.com IN A +E(0)K (10.0.0.2)`)
	if e.Category != schema.CatDNS || e.Domain != "www.example.com" || e.SrcIP != "10.0.0.44" {
		t.Fatalf("%+v", e)
	}
}

func TestGenericJSONAndUnknown(t *testing.T) {
	e := parse(t, `{"timestamp":"2026-12-18T10:00:00Z","source.ip":"10.0.0.1","destination.ip":"10.0.0.2","event.action":"deny","message":"hello"}`)
	if e.SrcIP != "10.0.0.1" || e.Action != "deny" || e.Category != schema.CatNetwork {
		t.Fatalf("%+v", e)
	}
	e = parse(t, `just some text without structure`)
	if e.Message == "" || e.SourceType != "syslog" {
		t.Fatalf("%+v", e)
	}
}

func TestClockSkew(t *testing.T) {
	e := parse(t, `<14>1 2001-01-01T00:00:00Z host app - - - old clock`)
	if !e.HasTag("clock_skew") || !e.Timestamp.Equal(now) {
		t.Fatalf("%v %v", e.Tags, e.Timestamp)
	}
}

func TestCEFExtensionSpaces(t *testing.T) {
	c, ok := ParseCEF(`CEF:0|Acme|Widget|1.0|100|Login failed|5|src=10.0.0.1 suser=John Smith msg=bad password for user cs1Label=Policy Name cs1=Corp Policy`)
	if !ok || c.Ext["suser"] != "John Smith" || c.Ext["msg"] != "bad password for user" || c.Ext["policy_name"] != "Corp Policy" {
		t.Fatalf("%+v", c.Ext)
	}
}

func BenchmarkParseFortinet(b *testing.B) {
	p := New()
	r := schema.RawEvent{ReceivedAt: now, Raw: `<189>date=2026-12-18 time=11:45:00 devname="FGT-HQ" devid="FG100F" logid="0000000013" type="traffic" subtype="forward" level="notice" vd="root" srcip=10.0.1.20 srcport=55555 srcintf="lan" dstip=93.184.216.34 dstport=443 dstintf="wan1" proto=6 action="accept" policyid=5 service="HTTPS" sentbyte=1200 rcvdbyte=50000`}
	for i := 0; i < b.N; i++ {
		_ = p.Parse(r)
	}
}
