package server

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bhd-cap/logged/internal/enrich"
	"github.com/bhd-cap/logged/internal/meta"
	"github.com/bhd-cap/logged/internal/scanner"
	"github.com/bhd-cap/logged/internal/schema"
)

func TestIPDetails(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	var ownerCalls atomic.Int32
	e.s.OwnerHook = func(_ context.Context, ip string) (*enrich.Owner, error) {
		ownerCalls.Add(1)
		switch ip {
		case "203.0.113.66":
			return &enrich.Owner{Org: "Example Bulletproof Hosting", NetName: "BPH", Country: "RU", Registry: "ripe", AbuseEmail: "abuse@bph.example"}, nil
		case "20.190.151.7":
			return &enrich.Owner{Org: "Microsoft Corporation", NetName: "MSFT", Country: "US", Registry: "arin"}, nil
		}
		return nil, nil
	}
	e.s.PublicNames = func(_ context.Context, ip string) []string {
		if ip == "20.190.151.7" {
			return []string{"login.microsoftonline.com"}
		}
		return nil
	}
	e.s.InternalNames = func(_ context.Context, tenant string, ips []string) map[string][]string {
		out := map[string][]string{}
		for _, ip := range ips {
			if tenant == "acme" && ip == "10.1.2.3" {
				out[ip] = []string{"ws-17.acme.local"}
			}
		}
		return out
	}
	// intel, a scanned host, traffic and an incident
	if err := e.m.PutIndicator(ctx, &meta.Indicator{Type: "cidr", Value: "203.0.113.64/28", Source: "Test feed", Severity: schema.SevHigh, Threat: "Cobalt Strike C2"}); err != nil {
		t.Fatal(err)
	}
	if err := e.s.ReloadIntel(ctx); err != nil {
		t.Fatal(err)
	}
	if err := e.m.PutAsset(ctx, &meta.Asset{ID: meta.AssetID("acme", "10.1.2.9"), TenantID: "acme", IP: "10.1.2.9", Hostname: "file01",
		Services: []scanner.Service{{Port: 445, Proto: "tcp", Name: "smb"}}, OpenFindings: map[string]int{"critical": 1, "high": 2}, KEV: true}); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	var evs []schema.Event
	for i := range 4 {
		action := "allow"
		if i == 0 {
			action = "block"
		}
		evs = append(evs, schema.Event{ID: schema.NewID(), TenantID: "acme", Timestamp: now.Add(-time.Duration(i) * time.Hour), Category: schema.CatNetwork,
			SrcIP: "10.1.2.3", DstIP: "203.0.113.66", DstPort: 443, Host: "WS-17", Action: action, BytesOut: 2048})
	}
	evs = append(evs, schema.Event{ID: schema.NewID(), TenantID: "globex", Timestamp: now, Category: schema.CatNetwork, SrcIP: "10.9.9.9", DstIP: "203.0.113.66", DstPort: 443, Action: "allow"})
	if err := e.s.Store.Insert(ctx, evs); err != nil {
		t.Fatal(err)
	}
	if err := e.m.PutIncident(ctx, &meta.Incident{TenantID: "acme", Number: 7, Title: "Beaconing to C2", Severity: schema.SevHigh, Status: "open",
		Entities: map[string][]string{"ip": {"10.1.2.3", "203.0.113.66"}}, FirstSeen: now, LastSeen: now}); err != nil {
		t.Fatal(err)
	}

	analyst := e.login("analyst@bh.test")
	code, body := analyst.do("POST", "/api/v1/tenants/acme/ip-details", map[string]any{"ips": []string{"203.0.113.66", "10.1.2.3", "10.1.2.9", "20.190.151.7", "203.0.113.66"}})
	if code != 200 {
		t.Fatalf("ip-details: %d %v", code, body)
	}
	var res struct {
		IPs []IPDetail `json:"ips"`
	}
	remarshal(t, body, &res)
	if len(res.IPs) != 4 {
		t.Fatalf("duplicates should collapse: %d", len(res.IPs))
	}
	by := map[string]IPDetail{}
	for _, d := range res.IPs {
		by[d.IP] = d
	}

	c2 := by["203.0.113.66"]
	if c2.Owner == nil || c2.Owner.Org != "Example Bulletproof Hosting" || c2.Network == nil || c2.Network.Kind != enrich.KindHosting {
		t.Fatalf("owner/network: %+v %+v", c2.Owner, c2.Network)
	}
	if c2.Intel == nil || c2.Intel.Threat != "Cobalt Strike C2" {
		t.Fatalf("intel by range: %+v", c2.Intel)
	}
	if c2.Activity == nil || c2.Activity.Events != 4 || c2.Activity.Actions["block"] != 1 || c2.Activity.Actions["allow"] != 3 || c2.Activity.BytesOut != 8192 {
		t.Fatalf("activity (this client only): %+v", c2.Activity)
	}
	if len(c2.Incidents) != 1 || c2.Incidents[0].Number != 7 {
		t.Fatalf("incidents: %+v", c2.Incidents)
	}
	if len(c2.Notes) == 0 || c2.Notes[0].Level != "bad" || !strings.Contains(c2.Notes[0].Text, "Cobalt Strike") {
		t.Fatalf("intel should lead the notes: %+v", c2.Notes)
	}
	if !hasNote(c2.Notes, "warn", "hosting provider") || !hasNote(c2.Notes, "warn", "blocked 1 connections but allowed 3") {
		t.Fatalf("notes: %+v", c2.Notes)
	}

	ws := by["10.1.2.3"]
	if !ws.Private || ws.NameSource != "client DNS" || len(ws.Names) != 1 || ws.Names[0] != "ws-17.acme.local" || ws.Owner != nil {
		t.Fatalf("internal name: %+v", ws)
	}
	file := by["10.1.2.9"]
	if file.Asset == nil || !file.Asset.KEV || file.NameSource != "scanner" || file.Asset.Ports[0] != "445/tcp smb" {
		t.Fatalf("asset: %+v", file.Asset)
	}
	if !hasNote(file.Notes, "bad", "known-exploited") {
		t.Fatalf("asset notes: %+v", file.Notes)
	}
	ms := by["20.190.151.7"]
	if ms.NameSource != "public DNS" || ms.Network == nil || ms.Network.Name != "Microsoft" || !hasNote(ms.Notes, "good", "Microsoft") {
		t.Fatalf("microsoft: %+v", ms)
	}
	if n := ownerCalls.Load(); n != 2 {
		t.Fatalf("owner lookups only for public addresses: %d", n)
	}

	// seen from that incident, it isn't listed again
	incs, _ := e.m.ListIncidents(ctx, meta.TenantScope("acme"), meta.IncidentFilter{})
	code, body = analyst.do("POST", "/api/v1/tenants/acme/ip-details", map[string]any{"ips": []string{"203.0.113.66"}, "exclude_incident": incs[0].ID})
	if code != 200 || stringsOf(body["ips"]) == "" || strings.Contains(stringsOf(body["ips"]), "Beaconing to C2") {
		t.Fatalf("exclude incident: %d %v", code, body)
	}
	// one address
	code, body = analyst.do("GET", "/api/v1/tenants/acme/ip/203.0.113.66", nil)
	if code != 200 || body["ip"] != "203.0.113.66" {
		t.Fatalf("single: %d %v", code, body)
	}
	// limits and access
	if code, _ = analyst.do("POST", "/api/v1/tenants/acme/ip-details", map[string]any{"ips": []string{"not-an-ip"}}); code != 400 {
		t.Fatalf("bad ip: %d", code)
	}
	many := make([]string, ipDetailMax+1)
	for i := range many {
		many[i] = "192.0.2.1"
	}
	if code, _ = analyst.do("POST", "/api/v1/tenants/acme/ip-details", map[string]any{"ips": many}); code != 400 {
		t.Fatalf("too many: %d", code)
	}
	if code, _ = analyst.do("GET", "/api/v1/tenants/globex/ip/203.0.113.66", nil); code != 403 {
		t.Fatalf("other client: %d", code)
	}
}

func hasNote(n []ipNote, level, text string) bool {
	for _, x := range n {
		if x.Level == level && strings.Contains(x.Text, text) {
			return true
		}
	}
	return false
}

func remarshal(t *testing.T, in, out any) {
	t.Helper()
	b, _ := json.Marshal(in)
	if err := json.Unmarshal(b, out); err != nil {
		t.Fatal(err)
	}
}

// The client's DNS servers are asked through its collector.
func TestIPDetailsClientDNS(t *testing.T) {
	e := setup(t)
	e.s.OwnerHook = func(context.Context, string) (*enrich.Owner, error) { return nil, nil }
	e.s.PublicNames = func(context.Context, string) []string { return nil }
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	admin := e.login("admin@bh.test")

	// servers are validated
	for _, bad := range [][]string{{"dns.acme.local"}, {"10.0.0.1:0"}, {"1.1.1.1", "1.1.1.2", "1.1.1.3", "1.1.1.4", "1.1.1.5", "1.1.1.6"}} {
		if code, _ := admin.do("PATCH", "/api/v1/tenants/acme", map[string]any{"dns_servers": bad}); code != 400 {
			t.Fatalf("dns_servers %v: %d", bad, code)
		}
	}
	// not set up yet: no lookup, no error
	code, body := admin.do("GET", "/api/v1/tenants/acme/ip/10.1.2.3", nil)
	if code != 200 || body["names"] != nil || body["errors"] != nil {
		t.Fatalf("unconfigured: %d %v", code, body)
	}
	if code, body = admin.do("PATCH", "/api/v1/tenants/acme", map[string]any{"dns_servers": []string{"10.1.0.10", "10.1.0.11:5353"}}); code != 200 {
		t.Fatalf("set dns: %d %v", code, body)
	}
	tn, _ := e.m.GetTenant(ctx, meta.AllScope, "acme")
	if len(tn.DNSServers) != 2 {
		t.Fatalf("saved: %v", tn.DNSServers)
	}
	// set up, but no collector online
	code, body = admin.do("GET", "/api/v1/tenants/acme/ip/10.1.2.3", nil)
	if code != 200 || !strings.Contains(stringsOf(body["errors"]), "no collector") {
		t.Fatalf("no collector: %d %v", code, body)
	}

	token, col, err := e.m.CreateCollector(ctx, "acme", "site", "HQ")
	if err != nil {
		t.Fatal(err)
	}
	col.LastSeen = time.Now()
	if err := e.m.PutCollector(ctx, col); err != nil {
		t.Fatal(err)
	}
	var asked atomic.Int32
	go func() {
		hc := &http.Client{Timeout: 30 * time.Second}
		for ctx.Err() == nil {
			req, _ := http.NewRequestWithContext(ctx, "GET", e.srv.URL+"/api/v1/collectors/auth-wait", nil)
			req.Header.Set("Authorization", "Bearer "+token)
			resp, err := hc.Do(req)
			if err != nil {
				return
			}
			var job struct {
				DNS *enrich.DNSRequest `json:"dns"`
			}
			if resp.StatusCode == 200 {
				json.NewDecoder(resp.Body).Decode(&job)
			}
			resp.Body.Close()
			if job.DNS == nil {
				continue
			}
			asked.Add(1)
			res := enrich.DNSResult{ID: job.DNS.ID, Names: map[string][]string{}}
			if strings.Join(job.DNS.Servers, ",") == "10.1.0.10,10.1.0.11:5353" {
				for _, ip := range job.DNS.IPs {
					if ip == "10.1.2.3" {
						res.Names[ip] = []string{"ws-17.acme.local"}
					}
				}
			}
			b, _ := json.Marshal(res)
			post, _ := http.NewRequestWithContext(ctx, "POST", e.srv.URL+"/api/v1/collectors/dns-result", bytes.NewReader(b))
			post.Header.Set("Authorization", "Bearer "+token)
			if r, err := hc.Do(post); err == nil {
				r.Body.Close()
			}
		}
	}()
	code, body = admin.do("POST", "/api/v1/tenants/acme/ip-details", map[string]any{"ips": []string{"10.1.2.3", "10.1.2.4", "8.8.8.8"}})
	if code != 200 {
		t.Fatalf("relay: %d %v", code, body)
	}
	var res struct {
		IPs []IPDetail `json:"ips"`
	}
	remarshal(t, body, &res)
	if res.IPs[0].NameSource != "client DNS" || res.IPs[0].Names[0] != "ws-17.acme.local" || len(res.IPs[1].Names) != 0 || len(res.IPs[0].Errors) != 0 {
		t.Fatalf("relayed names: %+v", res.IPs)
	}
	// answers (and misses) are cached
	admin.do("POST", "/api/v1/tenants/acme/ip-details", map[string]any{"ips": []string{"10.1.2.3", "10.1.2.4"}})
	if n := asked.Load(); n != 1 {
		t.Fatalf("collector asked %d times", n)
	}
}

func stringsOf(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}
