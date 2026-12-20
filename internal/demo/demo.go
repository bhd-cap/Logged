// Package demo seeds fictional MSSP clients and streams realistic multi-vendor
// telemetry (raw syslog/JSON through the real parsers, plus connector-shaped
// events) with embedded attack scenarios, so the platform can be evaluated
// end-to-end without any infrastructure or vendor credentials.
//
// All organizations, people and hostnames are fictional. Malicious IPs use
// RFC 5737 documentation ranges.
package demo

import (
	"context"
	"fmt"
	"log/slog"
	"math"
	"math/rand"
	"net"
	"strings"
	"time"

	"github.com/bhd-cap/logged/internal/ingest"
	"github.com/bhd-cap/logged/internal/meta"
	"github.com/bhd-cap/logged/internal/schema"
)

// Tenant describes a fictional client.
type Tenant struct {
	ID, Name, Tier, Net, FW, FWName, Domain, Country string
	Lat, Lon                                         float64
	Workstations, Servers, Users                     []string
	PublicIP                                         string
}

// Tenants are the demo clients.
var Tenants = []Tenant{
	{ID: "riverbend-health", Name: "Riverbend Health", Tier: "SIEM + NDR + MDR", Net: "10.10", FW: "checkpoint", FWName: "rb-gw-01", Domain: "riverbend.demo",
		Country: "US", Lat: 41.88, Lon: -87.63, PublicIP: "192.0.2.10",
		Workstations: []string{"RB-WS-0101", "RB-WS-0102", "RB-WS-0114", "RB-WS-0120", "RB-NURSE-07", "RB-NURSE-11", "RB-LAB-03", "RB-RAD-02"},
		Servers:      []string{"rb-dc01", "rb-dc02", "rb-ehr-app01", "rb-sql01", "rb-file01", "rb-sftp01", "rb-pacs01"},
		Users:        []string{"m.chen", "a.patel", "d.okafor", "s.romero", "k.nguyen", "l.brooks", "t.hale", "r.singh", "svc_backup", "administrator"}},
	{ID: "summit-legal", Name: "Summit Legal Group", Tier: "SIEM + MDR", Net: "10.20", FW: "fortinet", FWName: "FGT-SUMMIT-HQ", Domain: "summitlegal.demo",
		Country: "US", Lat: 39.74, Lon: -104.99, PublicIP: "192.0.2.20",
		Workstations: []string{"SLG-LT-001", "SLG-LT-004", "SLG-LT-009", "SLG-LT-015", "SLG-WS-RECEP", "SLG-LT-022"},
		Servers:      []string{"slg-dc01", "slg-docs01", "slg-file01", "slg-exch-hybrid"},
		Users:        []string{"j.alvarez", "p.whitfield", "e.morgan", "c.dubois", "n.ito", "b.kowalski", "admin.slg"}},
	{ID: "harbor-logistics", Name: "Harbor Logistics", Tier: "SIEM", Net: "10.30", FW: "paloalto", FWName: "PA-HARBOR-01", Domain: "harborlog.demo",
		Country: "US", Lat: 29.76, Lon: -95.37, PublicIP: "192.0.2.30",
		Workstations: []string{"HL-DISP-01", "HL-DISP-02", "HL-WH-SCAN-04", "HL-OFF-11", "HL-OFF-12", "HL-OFF-19"},
		Servers:      []string{"hl-dc01", "hl-erp01", "hl-sql02", "hl-file01", "hl-wms01"},
		Users:        []string{"g.ramirez", "h.sato", "o.ferreira", "y.cohen", "f.mbeki", "w.larsen", "svc_erp"}},
}

type dest struct {
	ip, country, app, domain string
	port                     uint16
}

// Benign destinations (well-known public cloud/CDN ranges) and their countries.
var benign = []dest{
	{"13.107.42.14", "US", "Microsoft 365", "outlook.office365.com", 443}, {"20.190.151.7", "US", "Microsoft 365", "login.microsoftonline.com", 443},
	{"52.96.88.130", "US", "Exchange Online", "outlook.office.com", 443}, {"142.250.72.110", "US", "Google", "www.google.com", 443},
	{"104.16.132.229", "US", "Cloudflare", "cdn.example-saas.com", 443}, {"151.101.1.69", "US", "Fastly", "cdn.jsdelivr.net", 443},
	{"52.216.44.110", "US", "Amazon S3", "s3.amazonaws.com", 443}, {"23.214.10.8", "US", "Akamai", "download.windowsupdate.com", 80},
	{"185.199.108.153", "US", "GitHub", "github.com", 443}, {"40.112.72.205", "NL", "Azure", "azure.microsoft.com", 443},
	{"51.140.12.4", "GB", "Azure UK", "portal.azure.com", 443}, {"46.4.88.20", "DE", "Hosting", "updates.vendor.de", 443},
	{"103.21.244.10", "SG", "Cloudflare", "api.partner-sg.com", 443}, {"35.190.44.18", "US", "Google Cloud", "storage.googleapis.com", 443},
	{"157.240.22.35", "IE", "Meta", "www.facebook.com", 443}, {"18.172.10.90", "JP", "Amazon CloudFront", "assets.shipping-jp.com", 443},
	{"99.84.10.11", "CA", "Amazon", "api.canada-carrier.com", 443}, {"8.8.8.8", "US", "DNS", "dns.google", 53},
}

// Hostile sources (documentation ranges) with assigned countries.
var hostile = []struct{ ip, country string }{
	{"203.0.113.9", "RU"}, {"203.0.113.45", "CN"}, {"198.51.100.23", "NG"}, {"198.51.100.77", "BR"}, {"192.0.2.201", "IR"},
	{"203.0.113.120", "KP"}, {"198.51.100.150", "VN"}, {"203.0.113.200", "RO"}, {"198.51.100.201", "IN"}, {"192.0.2.150", "UA"},
}

const (
	c2IP     = "203.0.113.66"
	c2Domain = "cdn-telemetry-sync.example"
	exfilIP  = "198.51.100.200"
)

var geoTable = func() []struct {
	n       *net.IPNet
	country string
} {
	var out []struct {
		n       *net.IPNet
		country string
	}
	add := func(cidr, c string) {
		_, n, _ := net.ParseCIDR(cidr)
		out = append(out, struct {
			n       *net.IPNet
			country string
		}{n, c})
	}
	add(c2IP+"/32", "RU")
	add(exfilIP+"/32", "RO")
	for _, h := range hostile {
		add(h.ip+"/32", h.country)
	}
	for _, d := range benign {
		add(d.ip+"/32", d.country)
	}
	add("13.0.0.0/8", "US")
	add("20.0.0.0/8", "US")
	add("52.0.0.0/8", "US")
	add("142.250.0.0/16", "US")
	add("104.16.0.0/12", "US")
	add("192.0.2.0/24", "US")
	return out
}()

// GeoLookup is the demo GeoIP fallback.
func GeoLookup(ip string) string {
	p := net.ParseIP(ip)
	if p == nil {
		return ""
	}
	for _, g := range geoTable {
		if g.n.Contains(p) {
			return g.country
		}
	}
	return ""
}

// Demo users (sign in with the demo buttons; no passwords).
var Users = []meta.User{
	{Email: "soc.admin@blackhawk.demo", Name: "Avery Stone (SOC Lead)", Role: meta.RoleMSSPAdmin, Source: "demo"},
	{Email: "analyst@blackhawk.demo", Name: "Jordan Reyes (SOC Analyst)", Role: meta.RoleMSSPAnalyst, Source: "demo"},
	{Email: "it.director@riverbend.demo", Name: "Morgan Lee (Riverbend IT Director)", Role: meta.RoleTenantAdmin, TenantID: "riverbend-health", Source: "demo"},
	{Email: "partner@summitlegal.demo", Name: "Casey Whitfield (Summit Managing Partner)", Role: meta.RoleTenantViewer, TenantID: "summit-legal", Source: "demo"},
}

// Seed creates tenants, users, collectors, connectors, intel and vulnerabilities.
func Seed(ctx context.Context, m *meta.Meta) error {
	now := time.Now().UTC()
	for _, t := range Tenants {
		if err := m.PutTenant(ctx, &meta.Tenant{ID: t.ID, Name: t.Name, Tier: t.Tier, RetentionDays: 395, Status: "active", AllowJIT: false,
			Networks:    []string{t.PublicIP + "/32"},
			DefaultRole: meta.RoleTenantViewer, EmailDomains: []string{t.Domain}, ExternalRefs: map[string]string{"onevision": "demo-" + t.ID}}); err != nil {
			return err
		}
	}
	for i := range Users {
		u := Users[i]
		if existing, err := m.UserByEmail(ctx, u.Email); err == nil {
			u.ID = existing.ID
		}
		if err := m.PutUser(ctx, &u); err != nil {
			return err
		}
	}
	// people who sign in other ways, so Settings → Users shows each state
	for _, u := range []meta.User{
		{Email: "nurse.manager@riverbend.demo", Name: "Riley Park", Role: meta.RoleTenantViewer, TenantID: "riverbend-health", Source: "invited",
			SignIn: "local", InvitedBy: "Morgan Lee (Riverbend IT Director)", InviteHash: "demo-pending-invitation", InviteExpires: now.Add(5 * 24 * time.Hour)},
		{Email: "it@summitlegal.demo", Name: "Sam Ortiz", Role: meta.RoleTenantAdmin, TenantID: "summit-legal", Source: "invited",
			SignIn: "entra", InvitedBy: "Avery Stone (SOC Lead)", LastLogin: now.Add(-26 * time.Hour)},
	} {
		u := u
		if existing, err := m.UserByEmail(ctx, u.Email); err == nil {
			u.ID = existing.ID
		}
		if err := m.PutUser(ctx, &u); err != nil {
			return err
		}
	}
	type col struct {
		tenant, name, site string
		ago                time.Duration
		eps                float64
	}
	for _, c := range []col{
		{"riverbend-health", "rb-collector-hq", "Chicago HQ (Proxmox LXC)", 20 * time.Second, 6.2},
		{"riverbend-health", "rb-collector-clinic", "North Clinic (Docker)", 35 * time.Second, 1.4},
		{"summit-legal", "slg-collector-01", "Denver Office (Docker)", 15 * time.Second, 3.1},
		{"harbor-logistics", "hl-collector-dc", "Houston DC (LXC)", 10 * time.Second, 4.8},
		{"harbor-logistics", "hl-collector-yard", "Port Yard (Docker)", 7 * time.Hour, 0},
	} {
		_, rec, err := m.CreateCollector(ctx, c.tenant, c.name, c.site)
		if err != nil {
			return err
		}
		rec.Version, rec.Hostname, rec.IP = "1.0.0", c.name, "10.0.0.5"
		rec.LastSeen = now.Add(-c.ago)
		rec.Stats = meta.CollectorStats{Received: uint64(c.eps * 86400 * 6), Forwarded: uint64(c.eps * 86400 * 6), EPS: c.eps, UptimeSec: 86400 * 6,
			Inputs: []meta.InputStat{{Name: "syslog-udp", Type: "syslog", Listen: "0.0.0.0:514", Events: uint64(c.eps * 86400 * 4)},
				{Name: "syslog-tcp", Type: "syslog", Listen: "0.0.0.0:601", Events: uint64(c.eps * 86400)}, {Name: "netflow", Type: "netflow", Listen: "0.0.0.0:2055", Events: uint64(c.eps * 86400)}}}
		if err := m.PutCollector(ctx, rec); err != nil {
			return err
		}
	}
	// Provider-level connectors (one MSP credential, org → tenant maps). Demo mode never runs them.
	type conn struct {
		typ, name, tenant string
		tmap              map[string]string
		cfg               map[string]string
		count             int
	}
	for _, c := range []conn{
		{"sentinelone", "SentinelOne (BlackHawk MSP)", "", map[string]string{"site-rb-001": "riverbend-health", "site-hl-004": "harbor-logistics"}, map[string]string{"base_url": "https://usea1-blackhawk.sentinelone.net"}, 412},
		{"huntress", "Huntress (BlackHawk MSP)", "", map[string]string{"10211": "riverbend-health", "10212": "summit-legal", "10213": "harbor-logistics"}, nil, 97},
		{"ninjaone", "NinjaOne RMM", "", map[string]string{"31": "riverbend-health", "32": "summit-legal", "33": "harbor-logistics"}, map[string]string{"base_url": "https://app.ninjarmm.com", "client_id": "demo"}, 5230},
		{"harmony_email", "Check Point Harmony Email", "", map[string]string{"mt-prod-us:summitlegal": "summit-legal", "mt-prod-us:riverbend": "riverbend-health"}, map[string]string{"client_id": "demo"}, 1880},
		{"zabbix", "Zabbix (NOC)", "", map[string]string{"Riverbend": "riverbend-health", "Summit": "summit-legal", "Harbor": "harbor-logistics"}, map[string]string{"url": "https://zabbix.blackhawk.demo/api_jsonrpc.php"}, 760},
		{"entra_id", "Entra ID — Summit Legal", "summit-legal", nil, map[string]string{"directory_id": "8f1c0e9a-0000-4000-8000-00000000d3m0"}, 9310},
		{"entra_id", "Entra ID — Riverbend", "riverbend-health", nil, map[string]string{"directory_id": "2b7d4c11-0000-4000-8000-00000000d3m0"}, 14205},
	} {
		mc := &meta.Connector{Type: c.typ, Name: c.name, TenantID: c.tenant, Enabled: true, TenantMap: c.tmap, Config: c.cfg,
			LastRun: now.Add(-3 * time.Minute), LastSuccess: now.Add(-3 * time.Minute), LastCount: c.count % 37, TotalCount: uint64(c.count)}
		mc.SecretKeys = []string{"(demo)"}
		if c.typ == "huntress" {
			mc.UnmappedOrgs = map[string]string{"10299": "Lakeside Dental (new client — map me)"}
		}
		if err := m.PutConnector(ctx, mc); err != nil {
			return err
		}
	}
	for _, ind := range []meta.Indicator{
		{Type: "ip", Value: c2IP, Source: "CISA AIS", Severity: schema.SevCritical, Description: "Cobalt Strike team server"},
		{Type: "domain", Value: c2Domain, Source: "BlackHawk TI", Severity: schema.SevHigh, Description: "Malware C2 domain"},
		{Type: "hash", Value: "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08", Source: "VirusTotal", Severity: schema.SevCritical, Description: "Beacon loader"},
		{Type: "cidr", Value: "192.0.2.192/27", Source: "Spamhaus DROP", Severity: schema.SevMedium, Description: "Hijacked netblock"},
	} {
		i := ind
		if err := m.PutIndicator(ctx, &i); err != nil {
			return err
		}
	}
	if err := seedDirectories(ctx, m, now); err != nil {
		return err
	}
	vulns := []meta.Vulnerability{
		{TenantID: "harbor-logistics", AssetHost: "PA-HARBOR-01", AssetIP: "10.30.0.1", CVE: "CVE-2024-3400", Title: "PAN-OS GlobalProtect command injection", Severity: 5, CVSS: 10, EPSS: 0.96, KEV: true, Port: 443, Solution: "Upgrade PAN-OS to a fixed release"},
		{TenantID: "harbor-logistics", AssetHost: "hl-erp01", AssetIP: "10.30.1.20", CVE: "CVE-2023-34362", Title: "MOVEit Transfer SQL injection", Severity: 5, CVSS: 9.8, EPSS: 0.94, KEV: true, Port: 443},
		{TenantID: "riverbend-health", AssetHost: "rb-sftp01", AssetIP: "10.10.1.25", CVE: "CVE-2024-6387", Title: "OpenSSH regreSSHion RCE", Severity: 4, CVSS: 8.1, EPSS: 0.42, Port: 22, Solution: "Upgrade OpenSSH to 9.8p1+"},
		{TenantID: "riverbend-health", AssetHost: "rb-pacs01", AssetIP: "10.10.1.40", CVE: "CVE-2021-44228", Title: "Apache Log4j RCE (Log4Shell)", Severity: 5, CVSS: 10, KEV: true, Port: 8443},
		{TenantID: "riverbend-health", AssetHost: "rb-ehr-app01", AssetIP: "10.10.1.12", CVE: "CVE-2023-44487", Title: "HTTP/2 Rapid Reset", Severity: 3, CVSS: 7.5, Port: 443},
		{TenantID: "summit-legal", AssetHost: "slg-exch-hybrid", AssetIP: "10.20.1.30", CVE: "CVE-2024-21410", Title: "Exchange Server privilege escalation", Severity: 5, CVSS: 9.8, KEV: true, Port: 443},
		{TenantID: "summit-legal", AssetHost: "SLG-LT-004", AssetIP: "10.20.2.14", CVE: "CVE-2024-38063", Title: "Windows TCP/IP IPv6 RCE", Severity: 5, CVSS: 9.8, Port: 0},
	}
	for i := range vulns {
		vulns[i].Scanner = "Nessus (import)"
		_ = m.UpsertVulnerability(ctx, &vulns[i])
	}
	return nil
}

// ---------------------------------------------------------------------------
// generator

// Generator streams events into the pipeline.
type Generator struct {
	P    *ingest.Pipeline
	M    *meta.Meta
	Rate float64 // events per minute per tenant (live)
	r    *rand.Rand
}

// NewGenerator returns a generator with a fixed seed (stable demos).
func NewGenerator(p *ingest.Pipeline, m *meta.Meta, rate float64) *Generator {
	if rate <= 0 {
		rate = 30
	}
	return &Generator{P: p, M: m, Rate: rate, r: rand.New(rand.NewSource(42))}
}

type batch struct {
	raws map[string][]schema.RawEvent
	evs  map[string][]schema.Event
}

func newBatch() *batch {
	return &batch{raws: map[string][]schema.RawEvent{}, evs: map[string][]schema.Event{}}
}

func (b *batch) raw(t string, at time.Time, src, input, format, line string) {
	b.raws[t] = append(b.raws[t], schema.RawEvent{ReceivedAt: at, SourceIP: src, Input: input, Format: format, Raw: line})
}

func (b *batch) ev(t string, e schema.Event) {
	if e.ID == "" {
		e.ID = schema.NewID()
	}
	b.evs[t] = append(b.evs[t], e)
}

func (g *Generator) flush(b *batch) {
	for t, rs := range b.raws {
		for len(rs) > 0 {
			n := min(len(rs), 2000)
			if _, err := g.P.SubmitRaw(t, "", rs[:n]); err != nil {
				time.Sleep(200 * time.Millisecond)
				continue
			}
			rs = rs[n:]
		}
	}
	for t, es := range b.evs {
		for len(es) > 0 {
			n := min(len(es), 2000)
			if _, err := g.P.SubmitEvents(t, es[:n]); err != nil {
				time.Sleep(200 * time.Millisecond)
				continue
			}
			es = es[n:]
		}
	}
}

func (g *Generator) waitDrain() {
	for i := 0; i < 600; i++ {
		s, d, c := g.P.QueueDepth()
		if s < 20_000 && d < 20_000 && c < 2000 {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// Run backfills history then streams live until ctx is done.
func (g *Generator) Run(ctx context.Context, backfill time.Duration) {
	start := time.Now().UTC().Add(-backfill).Truncate(time.Minute)
	slog.Info("demo: backfilling history", "from", start.Format(time.RFC3339))
	sc := newScenarios(start)
	n := 0
	for t := start; t.Before(time.Now().UTC()); t = t.Add(time.Minute) {
		if ctx.Err() != nil {
			return
		}
		b := newBatch()
		rate := g.Rate / 6
		if time.Since(t) < 24*time.Hour {
			rate = g.Rate / 2
		}
		for i := range Tenants {
			g.background(b, &Tenants[i], t, rate)
		}
		sc.at(g, b, t)
		g.flush(b)
		n++
		if n%240 == 0 {
			g.waitDrain()
		}
	}
	g.waitDrain()
	slog.Info("demo: backfill complete; streaming live events", "rate_per_min_per_tenant", g.Rate)
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	hb := time.NewTicker(30 * time.Second)
	defer hb.Stop()
	acc := 0.0
	for {
		select {
		case <-ctx.Done():
			return
		case <-hb.C:
			g.heartbeats(ctx)
		case now := <-tick.C:
			b := newBatch()
			acc += g.Rate / 60
			if acc >= 1 {
				k := acc
				acc = 0
				for i := range Tenants {
					g.background(b, &Tenants[i], now.UTC(), k)
				}
			}
			sc.live(g, b, now.UTC())
			g.flush(b)
		}
	}
}

func (g *Generator) heartbeats(ctx context.Context) {
	cs, err := g.M.ListCollectors(ctx, meta.AllScope)
	if err != nil {
		return
	}
	for i := range cs {
		c := &cs[i]
		if c.Name == "hl-collector-yard" { // stays offline to demo alerting on silent sites
			continue
		}
		c.LastSeen = time.Now().UTC()
		c.Stats.UptimeSec += 30
		add := uint64(c.Stats.EPS * 30)
		c.Stats.Received += add
		c.Stats.Forwarded += add
		_ = g.M.PutCollector(ctx, c)
	}
}

func (g *Generator) pick(s []string) string { return s[g.r.Intn(len(s))] }

func (g *Generator) hostIP(t *Tenant, host string) string {
	h := 0
	for _, c := range host {
		h = h*31 + int(c)
	}
	if h < 0 {
		h = -h
	}
	subnet := 2
	for _, s := range t.Servers {
		if s == host {
			subnet = 1
		}
	}
	return fmt.Sprintf("%s.%d.%d", t.Net, subnet, 10+h%200)
}

// diurnal scales activity: quiet nights and weekends, busy business hours (US Central).
func diurnal(at time.Time) float64 {
	local := at.Add(-6 * time.Hour)
	h := float64(local.Hour()) + float64(local.Minute())/60
	day := 0.25 + 0.75*math.Exp(-math.Pow((h-13)/3.6, 2))
	if wd := local.Weekday(); wd == time.Saturday || wd == time.Sunday {
		day *= 0.45
	}
	return day
}

// background emits normal activity for one tenant-minute (n ≈ events).
func (g *Generator) background(b *batch, t *Tenant, at time.Time, n float64) {
	n *= diurnal(at) * 1.6
	count := int(n)
	if g.r.Float64() < n-float64(count) {
		count++
	}
	for i := 0; i < count; i++ {
		ts := at.Add(time.Duration(g.r.Intn(59000)) * time.Millisecond)
		switch x := g.r.Float64(); {
		case x < 0.42:
			g.outbound(b, t, ts)
		case x < 0.52:
			g.inboundNoise(b, t, ts)
		case x < 0.58:
			g.internal(b, t, ts)
		case x < 0.72:
			g.dns(b, t, ts)
		case x < 0.84:
			g.windowsAuth(b, t, ts)
		case x < 0.93:
			g.entra(b, t, ts, "", "", 0, 0, true)
		case x < 0.96:
			g.ninja(b, t, ts)
		case x < 0.98:
			g.zabbix(b, t, ts)
		default:
			g.harmony(b, t, ts, "graymail")
		}
	}
}

func (g *Generator) firewall(b *batch, t *Tenant, ts time.Time, src string, sport uint16, dst string, dport uint16, proto, action, app string, out, in uint64, user string) {
	fwIP := t.Net + ".0.1"
	switch t.FW {
	case "checkpoint":
		act := map[string]string{"allow": "Accept", "deny": "Drop"}[action]
		prod := "VPN-1 & FireWall-1"
		extra := ""
		if app != "" && action == "allow" {
			prod = "Application Control"
			extra = fmt.Sprintf(`; appi_name:"%s"; app_category:"Business Application"`, app)
		}
		if user != "" {
			extra += fmt.Sprintf(`; src_user_name:"%s"`, user)
		}
		pn := map[string]string{"tcp": "6", "udp": "17"}[proto]
		line := fmt.Sprintf(`<134>1 %s %s CheckPoint 4152 - [action:"%s"; ifdir:"outbound"; origin:"%s"; originsicname:"CN=%s,O=rb-mgmt"; product:"%s"; proto:"%s"; s_port:"%d"; service:"%d"; src:"%s"; dst:"%s"; rule_name:"%s"; client_outbound_bytes:"%d"; client_inbound_bytes:"%d"; time:"%d"%s]`,
			ts.Format(time.RFC3339), t.FWName, act, fwIP, t.FWName, prod, pn, sport, dport, src, dst, ruleName(action), out, in, ts.Unix(), extra)
		b.raw(t.ID, ts, fwIP, "syslog-udp", "", line)
	case "fortinet":
		act := map[string]string{"allow": "close", "deny": "deny"}[action]
		pn := map[string]string{"tcp": "6", "udp": "17"}[proto]
		line := fmt.Sprintf(`<189>date=%s time=%s devname="%s" devid="FG100FTK2300001" eventtime=%d tz="+0000" logid="0000000013" type="traffic" subtype="forward" level="notice" vd="root" srcip=%s srcport=%d srcintf="lan" dstip=%s dstport=%d dstintf="wan1" proto=%s action="%s" policyid=%d policyname="%s" service="%s" app="%s" sentbyte=%d rcvdbyte=%d duration=%d user="%s"`,
			ts.Format("2006-01-02"), ts.Format("15:04:05"), t.FWName, ts.UnixNano(), src, sport, dst, dport, pn, act, 3, ruleName(action), svc(dport), app, out, in, 1+g.r.Intn(120), user)
		b.raw(t.ID, ts, fwIP, "syslog-udp", "", line)
	default: // paloalto
		act := map[string]string{"allow": "allow", "deny": "deny"}[action]
		f := make([]string, 44)
		f[0], f[1], f[2], f[3], f[4], f[6] = "1", ts.Format("2006/01/02 15:04:05"), "012801096514", "TRAFFIC", "end", ts.Format("2006/01/02 15:04:05")
		f[7], f[8], f[11], f[12], f[14], f[15], f[16], f[17] = src, dst, ruleName(action), user, strings.ToLower(strings.ReplaceAll(firstNonEmpty(app, "ssl"), " ", "-")), "vsys1", "trust", "untrust"
		f[24], f[25], f[29], f[30] = fmt.Sprint(sport), fmt.Sprint(dport), proto, act
		f[31], f[32], f[33], f[34], f[36] = fmt.Sprint(out+in), fmt.Sprint(out), fmt.Sprint(in), fmt.Sprint(2+g.r.Intn(80)), fmt.Sprint(1+g.r.Intn(300))
		line := fmt.Sprintf("<14>%s %s %s", ts.Format("Jan _2 15:04:05"), t.FWName, strings.Join(f, ","))
		b.raw(t.ID, ts, fwIP, "syslog-udp", "", line)
	}
}

func ruleName(action string) string {
	if action == "deny" {
		return "Cleanup / Default Deny"
	}
	return "Allow Outbound Web"
}

func svc(port uint16) string {
	return map[uint16]string{443: "HTTPS", 80: "HTTP", 53: "DNS", 22: "SSH", 3389: "RDP", 445: "SMB"}[port]
}

func firstNonEmpty(v ...string) string {
	for _, s := range v {
		if s != "" {
			return s
		}
	}
	return ""
}

func (g *Generator) outbound(b *batch, t *Tenant, ts time.Time) {
	host := g.pick(append(t.Workstations, t.Servers...))
	d := benign[g.r.Intn(len(benign))]
	out := uint64(500 + g.r.Intn(60_000))
	in := uint64(2000 + g.r.Intn(900_000))
	if strings.Contains(host, "file") || strings.Contains(host, "sql") {
		out = uint64(50_000 + g.r.Intn(4_000_000))
	}
	action := "allow"
	if g.r.Float64() < 0.04 {
		action = "deny"
	}
	g.firewall(b, t, ts, g.hostIP(t, host), uint16(49152+g.r.Intn(16000)), d.ip, d.port, "tcp", action, d.app, out, in, g.pick(t.Users))
}

func (g *Generator) inboundNoise(b *batch, t *Tenant, ts time.Time) {
	h := hostile[g.r.Intn(len(hostile))]
	port := []uint16{22, 23, 445, 3389, 1433, 5900, 8080, 443, 25}[g.r.Intn(9)]
	g.firewall(b, t, ts, h.ip, uint16(1024+g.r.Intn(60000)), t.PublicIP, port, "tcp", "deny", "", 60, 0, "")
}

func (g *Generator) internal(b *batch, t *Tenant, ts time.Time) {
	src := g.hostIP(t, g.pick(t.Workstations))
	srv := g.pick(t.Servers)
	port := []uint16{445, 443, 88, 389, 135, 1433}[g.r.Intn(6)]
	line := fmt.Sprintf(`{"_path":"conn","ts":%.3f,"uid":"C%x","id.orig_h":"%s","id.orig_p":%d,"id.resp_h":"%s","id.resp_p":%d,"proto":"tcp","service":"%s","duration":%.2f,"orig_bytes":%d,"resp_bytes":%d,"conn_state":"SF","orig_pkts":%d,"resp_pkts":%d}`,
		float64(ts.UnixMilli())/1000, g.r.Int63(), src, 49152+g.r.Intn(16000), g.hostIP(t, srv), port, map[uint16]string{445: "smb", 443: "ssl", 88: "krb", 389: "ldap"}[port],
		g.r.Float64()*20, 400+g.r.Intn(90000), 1000+g.r.Intn(400000), 5+g.r.Intn(80), 5+g.r.Intn(200))
	b.raw(t.ID, ts, t.Net+".0.250", "file", "json", line)
}

var domains = []string{"outlook.office365.com", "teams.microsoft.com", "www.google.com", "login.microsoftonline.com", "update.vendor-ehr.com",
	"cdn.jsdelivr.net", "api.ups.example", "github.com", "s3.amazonaws.com", "clients4.google.com", "time.windows.com", "www.linkedin.com"}

func (g *Generator) dns(b *batch, t *Tenant, ts time.Time) {
	src := g.hostIP(t, g.pick(t.Workstations))
	q := g.pick(domains)
	line := fmt.Sprintf(`{"_path":"dns","ts":%.3f,"uid":"D%x","id.orig_h":"%s","id.orig_p":%d,"id.resp_h":"%s.0.53","id.resp_p":53,"proto":"udp","query":"%s","qtype_name":"A","rcode_name":"NOERROR","answers":["%s"]}`,
		float64(ts.UnixMilli())/1000, g.r.Int63(), src, 50000+g.r.Intn(15000), t.Net, q, benign[g.r.Intn(len(benign))].ip)
	b.raw(t.ID, ts, t.Net+".0.250", "file", "json", line)
}

func (g *Generator) windowsAuth(b *batch, t *Tenant, ts time.Time) {
	user := g.pick(t.Users)
	ws := g.pick(t.Workstations)
	id, status := 4624, ""
	if g.r.Float64() < 0.08 {
		id, status = 4625, `,"Status":"0xc000006d","SubStatus":"0xc000006a"`
	}
	line := fmt.Sprintf(`{"@timestamp":"%s","event":{"code":"%d"},"winlog":{"event_id":%d,"channel":"Security","computer_name":"%s.%s","event_data":{"TargetUserName":"%s","TargetDomainName":"%s","IpAddress":"%s","LogonType":"%d","WorkstationName":"%s"%s}},"host":{"name":"%s"},"message":"%s"}`,
		ts.Format(time.RFC3339Nano), id, id, t.Servers[0], t.Domain, user, strings.ToUpper(strings.Split(t.Domain, ".")[0]), g.hostIP(t, ws),
		[]int{2, 3, 3, 10}[g.r.Intn(4)], ws, status, t.Servers[0], map[int]string{4624: "An account was successfully logged on.", 4625: "An account failed to log on."}[id])
	b.raw(t.ID, ts, g.hostIP(t, t.Servers[0]), "http", "json", line)
}

func (g *Generator) entra(b *batch, t *Tenant, ts time.Time, user, ip string, lat, lon float64, normal bool) {
	if user == "" {
		user = g.pick(t.Users)
	}
	if strings.HasPrefix(user, "svc_") || user == "administrator" {
		return
	}
	upn := user + "@" + t.Domain
	country, city := t.Country, "HQ"
	if normal {
		ip = fmt.Sprintf("192.0.2.%d", 10+g.r.Intn(40))
		lat, lon = t.Lat+g.r.Float64()*0.2, t.Lon+g.r.Float64()*0.2
	} else {
		country = GeoLookup(ip)
		city = "Unknown"
	}
	e := schema.Event{Timestamp: ts, SourceType: "entra_id", Vendor: "Microsoft", Product: "Entra ID", Category: schema.CatAuthentication, Action: "login",
		Outcome: schema.OutcomeSuccess, User: upn, SrcIP: ip, SrcCountry: country, Application: g.pick([]string{"Office 365 Exchange Online", "Microsoft Teams", "SharePoint Online", "Azure Portal"}),
		Message: "Sign-in by " + upn, Severity: schema.SevInfo, Attrs: map[string]string{"result_code": "0", "client_app": "Browser",
			"geo_lat": fmt.Sprintf("%.4f", lat), "geo_lon": fmt.Sprintf("%.4f", lon), "geo_city": city, "conditional_access": "success"}}
	if normal && g.r.Float64() < 0.06 {
		e.Outcome, e.Severity = schema.OutcomeFailure, schema.SevLow
		e.Attrs["result_code"] = "50126"
		e.Attrs["failure_reason"] = "Invalid username or password"
	}
	b.ev(t.ID, e)
}

func (g *Generator) ninja(b *batch, t *Tenant, ts time.Time) {
	host := g.pick(append(t.Workstations, t.Servers...))
	kind := g.r.Intn(3)
	e := schema.Event{Timestamp: ts, SourceType: "ninjaone", Vendor: "NinjaOne", Product: "NinjaOne RMM", Host: host, Severity: schema.SevInfo}
	switch kind {
	case 0:
		e.Category, e.Action, e.Message = schema.CatSystem, "patch", "Patch KB5048667 installed successfully"
	case 1:
		e.Category, e.Action, e.Severity, e.Message = schema.CatMonitoring, "triggered", schema.SevLow, "Disk C: free space below 15%"
	default:
		e.Category, e.Action, e.Message = schema.CatAudit, "script", "Script 'Clear Temp Files' executed by BlackHawk automation"
	}
	b.ev(t.ID, e)
}

func (g *Generator) zabbix(b *batch, t *Tenant, ts time.Time) {
	host := g.pick(t.Servers)
	p := g.pick([]string{"High CPU utilization (over 90% for 5m)", "Interface Gi0/1: link down", "Free disk space is less than 10% on /var", "Service 'MSSQLSERVER' is not running", "Zabbix agent is not available (for 3m)"})
	sev := uint8(2 + g.r.Intn(3))
	b.ev(t.ID, schema.Event{Timestamp: ts, SourceType: "zabbix", Vendor: "Zabbix", Product: "Zabbix", Category: schema.CatMonitoring, Host: host,
		Signature: p, Message: p, Action: "problem", Outcome: schema.OutcomeFailure, Severity: sev})
}

func (g *Generator) harmony(b *batch, t *Tenant, ts time.Time, typ string) {
	user := g.pick(t.Users) + "@" + t.Domain
	sev := schema.SevLow
	cat := schema.CatEmail
	state := "new"
	desc := "Bulk marketing email delivered to junk"
	switch typ {
	case "phishing":
		sev, cat, state, desc = schema.SevHigh, schema.CatAlert, "detected", "Credential phishing: 'Shared document — sign in to view' impersonating DocuSign"
	case "phishing-quarantined":
		typ = "phishing"
		sev, cat, state, desc = schema.SevMedium, schema.CatAlert, "quarantined", "Phishing quarantined before delivery: invoice lure with credential-harvesting link"
	}
	b.ev(t.ID, schema.Event{Timestamp: ts, SourceType: "harmony_email", Vendor: "Check Point", Product: "Harmony Email & Collaboration (office365_emails)",
		Category: cat, Signature: map[bool]string{true: "Phishing email from no-reply@docusign-secure.example", false: "Bulk email (" + typ + ")"}[typ == "phishing"], Message: desc, User: user, Severity: sev, Action: state,
		Attrs: map[string]string{"sender": "no-reply@docusign-secure.example", "sender_domain": "docusign-secure.example", "event_type": typ, "state": state, "alert_id": schema.NewID()}})
}

// seedDirectories gives each demo client an Active Directory (and Riverbend
// an Entra ID) with a few admins, so privileged-account scoring and the
// Identity page's directory panel have something to show.
func seedDirectories(ctx context.Context, m *meta.Meta, now time.Time) error {
	admins := map[string]map[string][]string{
		"riverbend-health": {"administrator": {"Domain Admins", "Enterprise Admins"}, "t.hale": {"Domain Admins"}, "svc_backup": {"Backup Operators"}},
		"summit-legal":     {"admin.slg": {"Domain Admins"}, "c.dubois": {"Account Operators"}},
		"harbor-logistics": {"w.larsen": {"Domain Admins"}},
	}
	for i, t := range Tenants {
		var ids []meta.Identity
		for j, u := range t.Users {
			id := meta.Identity{ExternalID: fmt.Sprintf("demo-%s-%s", t.ID, u), SAM: u, UPN: u + "@" + t.Domain, Email: u + "@" + t.Domain,
				DisplayName: u, Enabled: true, Kind: "member", LastLogon: now.Add(-time.Duration(1+j*5) * time.Hour), Created: now.AddDate(-2, 0, -j)}
			if strings.HasPrefix(u, "svc_") {
				id.Kind = "service"
			}
			if via := admins[t.ID][u]; via != nil {
				id.Privileged, id.PrivilegedVia = true, via
			}
			if u == "admin.slg" { // an admin nobody has used in months
				id.LastLogon = now.AddDate(0, -4, 0)
			}
			ids = append(ids, id)
		}
		ids = append(ids, meta.Identity{ExternalID: fmt.Sprintf("demo-%s-former", t.ID), SAM: "former.it", UPN: "former.it@" + t.Domain,
			DisplayName: "Former IT contractor", Enabled: false, Privileged: i == 0, PrivilegedVia: map[bool][]string{true: {"Domain Admins"}}[i == 0],
			LastLogon: now.AddDate(0, -7, 0)})
		if _, _, _, err := m.SyncIdentities(ctx, t.ID, "ad", t.Domain, ids); err != nil {
			return err
		}
	}
	// Riverbend also syncs Entra ID (Microsoft 365)
	rb := Tenants[0]
	_, _, _, err := m.SyncIdentities(ctx, rb.ID, "entra", "demo-riverbend-tenant", []meta.Identity{
		{ExternalID: "e-romero", UPN: "s.romero@" + rb.Domain, Email: "s.romero@" + rb.Domain, DisplayName: "Sofia Romero", Enabled: true, Kind: "member",
			Privileged: true, PrivilegedVia: []string{"Global Administrator"}, LastLogon: now.Add(-2 * time.Hour)},
		{ExternalID: "e-chen", UPN: "m.chen@" + rb.Domain, Email: "m.chen@" + rb.Domain, DisplayName: "Ming Chen", Enabled: true, Kind: "member", LastLogon: now.Add(-30 * time.Minute)},
		{ExternalID: "e-guest", UPN: "auditor_ext#EXT#@riverbend.onmicrosoft.com", DisplayName: "External auditor", Enabled: true, Kind: "guest", LastLogon: now.AddDate(0, -1, 0)},
	})
	return err
}
