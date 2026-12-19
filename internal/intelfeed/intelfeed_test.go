package intelfeed

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
)

func feed(id string) Feed { f, _ := Lookup(id); return f }

func TestParseThreatFox(t *testing.T) {
	body := `{"query_status":"ok","data":[
	 {"id":"1300001","ioc":"45.61.137.12:443","threat_type":"botnet_cc","ioc_type":"ip:port","malware":"win.cobalt_strike","malware_printable":"Cobalt Strike","confidence_level":100,"first_seen":"2026-12-18 10:00:00 UTC","last_seen":null,"tags":["c2"]},
	 {"id":"1300002","ioc":"update-chk.example","threat_type":"payload_delivery","ioc_type":"domain","malware":"win.lumma","malware_printable":"Lumma Stealer","confidence_level":75,"first_seen":"2026-12-18 11:00:00 UTC"},
	 {"id":"1300003","ioc":"10.0.0.5:80","threat_type":"botnet_cc","ioc_type":"ip:port","malware_printable":"Cobalt Strike","confidence_level":50,"first_seen":"2026-12-18 11:00:00 UTC"},
	 {"id":"1300004","ioc":"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855","ioc_type":"sha256_hash","malware_printable":"Unknown malware","confidence_level":50,"first_seen":"2026-12-18 12:00:00 UTC"},
	 {"id":"1300005","ioc":"github.com","ioc_type":"domain","malware_printable":"AsyncRAT","confidence_level":50,"first_seen":"2026-12-18 12:00:00 UTC"}
	]}`
	items, err := Parse(feed("threatfox"), strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 3 { // private IP and a shared platform domain are dropped
		t.Fatalf("items: %+v", items)
	}
	if it := items[0]; it.Type != "ip" || it.Value != "45.61.137.12" || it.Threat != "Cobalt Strike" || it.Confidence != 100 || it.Ref == "" || it.Seen.IsZero() {
		t.Fatalf("ip:port item: %+v", it)
	}
	if items[1].Type != "domain" || items[1].Threat != "Lumma Stealer" || items[2].Threat != "Unattributed malware" || items[2].Type != "hash" {
		t.Fatalf("items: %+v", items)
	}
	if _, err := Parse(feed("threatfox"), strings.NewReader(`{"query_status":"no_result","data":"Your search did not yield any results"}`)); err != nil {
		t.Fatalf("no_result: %v", err)
	}
	if _, err := Parse(feed("threatfox"), strings.NewReader(`{"query_status":"unknown_auth_key"}`)); err == nil {
		t.Fatal("bad status accepted")
	}
}

func TestParseOtherFormats(t *testing.T) {
	urlhaus := `{"query_status":"ok","urls":[
	 {"url":"http://198.51.100.20/bins/mozi.m","url_status":"online","threat":"malware_download","date_added":"2026-12-19 08:00:00 UTC","tags":["elf","Mozi","32-bit"]},
	 {"url":"https://files.example/invoice.zip","url_status":"offline","tags":["zip"]},
	 {"url":"https://dl.example/a.exe","url_status":"online","tags":null}]}`
	items, err := Parse(feed("urlhaus"), strings.NewReader(urlhaus))
	if err != nil || len(items) != 2 || items[0].Threat != "Mozi" || items[1].Threat != "Malware download URL" {
		t.Fatalf("urlhaus: %v %+v", err, items)
	}
	bazaar := `{"query_status":"ok","data":[{"sha256_hash":"A1B2C3D4E5F60718293A4B5C6D7E8F90A1B2C3D4E5F60718293A4B5C6D7E8F90","signature":"AgentTesla","first_seen":"2026-12-19 07:00:00","tags":["exe"]},
	 {"sha256_hash":"b1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90","signature":null,"tags":["exe","RedLineStealer"]}]}`
	items, err = Parse(feed("malwarebazaar"), strings.NewReader(bazaar))
	if err != nil || len(items) != 2 || items[0].Threat != "AgentTesla" || items[0].Value != strings.ToLower(items[0].Value) || items[1].Threat != "RedLineStealer" {
		t.Fatalf("bazaar: %v %+v", err, items)
	}
	today := time.Now().UTC().Format("2006-01-02")
	feodo := `[{"ip_address":"50.16.16.211","port":443,"status":"online","last_online":"` + today + `","malware":"QakBot"},
	 {"ip_address":"162.243.103.246","port":8080,"status":"offline","last_online":"2022-03-07","malware":"Emotet"}]`
	items, err = Parse(feed("feodo"), strings.NewReader(feodo))
	if err != nil || len(items) != 1 || items[0].Threat != "QakBot" || items[0].Type != "ip" {
		t.Fatalf("feodo: %v %+v", err, items)
	}
	drop := "{\"cidr\":\"1.10.16.0/20\",\"sblid\":\"SBL256894\",\"rir\":\"apnic\"}\n{\"cidr\":\"10.0.0.0/8\"}\n{\"type\":\"metadata\",\"records\":2}\n"
	items, err = Parse(feed("spamhaus-drop"), strings.NewReader(drop))
	if err != nil || len(items) != 1 || items[0].Type != "cidr" || items[0].Threat != "Spamhaus DROP netblock" || items[0].Ref != "SBL256894" {
		t.Fatalf("drop: %v %+v", err, items)
	}
	plain := "# comment\n171.25.193.25\n171.25.193.25\n80.67.167.81 ; note\n\n127.0.0.1\nnot an ioc\n"
	items, err = Parse(feed("tor-exits"), strings.NewReader(plain))
	if err != nil || len(items) != 2 || items[0].Threat != "Tor exit node" || items[0].Severity != feed("tor-exits").Severity {
		t.Fatalf("plain: %v %+v", err, items)
	}
	otx := `{"results":[{"id":"abc","name":"Weekly phishing kit roundup","adversary":"","modified":"2026-12-18T09:00:00.123000",
	  "malware_families":[{"id":"Win32:Remcos","display_name":"Remcos"}],
	  "indicators":[{"indicator":"evil-login.example","type":"domain"},{"indicator":"203.0.113.9","type":"IPv4"},{"indicator":"x","type":"email"}]},
	 {"id":"def","name":"APT report","adversary":"APT29","malware_families":["SUNBURST"],"indicators":[{"indicator":"https://apt.example/a","type":"URL"}]}],"next":null}`
	items, err = Parse(feed("otx"), strings.NewReader(otx))
	if err != nil || len(items) != 3 || items[0].Threat != "Remcos" || items[2].Threat != "APT29" {
		t.Fatalf("otx: %v %+v", err, items)
	}
}

func TestFetchSendsKeysAndExplainsRefusals(t *testing.T) {
	var gotKey, gotBody string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotKey = r.Header.Get("Auth-Key")
		b, _ := io.ReadAll(r.Body)
		gotBody = string(b)
		if gotKey != "good" {
			w.WriteHeader(401)
			return
		}
		w.Write([]byte(`{"query_status":"ok","data":[{"id":1,"ioc":"bad.example","ioc_type":"domain","malware_printable":"Remcos","confidence_level":90,"first_seen":"2026-12-19 00:00:00 UTC"}]}`))
	}))
	defer srv.Close()
	f := feed("threatfox")
	f.URL = srv.URL
	if _, err := Fetch(context.Background(), nil, f, ""); err == nil || !strings.Contains(err.Error(), "Auth-Key") {
		t.Fatalf("missing key: %v", err)
	}
	if _, err := Fetch(context.Background(), nil, f, "bad"); err == nil || !strings.Contains(err.Error(), "refused") {
		t.Fatalf("bad key: %v", err)
	}
	items, err := Fetch(context.Background(), nil, f, "good")
	if err != nil || len(items) != 1 || !strings.Contains(gotBody, "get_iocs") {
		t.Fatalf("fetch: %v %+v %q", err, items, gotBody)
	}
}

func TestGroupRanksThreats(t *testing.T) {
	now := time.Now()
	var items []Sourced
	add := func(feed, threat string, n int, seen time.Time) {
		for i := 0; i < n; i++ {
			items = append(items, Sourced{Item: Item{Type: "ip", Value: threat + string(rune('a'+i)), Threat: threat, Severity: 4, Seen: seen}, Feed: feed})
		}
	}
	add("threatfox", "Cobalt Strike", 5, now.Add(-time.Hour))
	add("feodo", "Cobalt Strike", 1, now.Add(-48*time.Hour))
	add("feodo", "QakBot", 3, now.Add(-2*time.Hour))
	add("tor-exits", "Tor exit node", 3, now.Add(-time.Minute))
	g := Group(items, now)
	if len(g) != 3 || g[0].Name != "Cobalt Strike" || g[0].Count != 6 || len(g[0].Feeds) != 2 || g[0].New24h != 5 {
		t.Fatalf("group: %+v", g)
	}
	if g[1].Name != "Tor exit node" { // same count as QakBot, seen more recently
		t.Fatalf("tie order: %+v", g)
	}
}

func TestCatalogIsComplete(t *testing.T) {
	ids := map[string]bool{}
	for _, f := range Catalog() {
		if f.ID == "" || ids[f.ID] || f.URL == "" || f.TTLDays <= 0 || f.IntervalHours <= 0 || f.Severity == 0 || len(f.Types) == 0 {
			t.Errorf("incomplete: %+v", f)
		}
		if f.Key != "" && Keys[f.Key].Name == "" {
			t.Errorf("%s: unknown key %s", f.ID, f.Key)
		}
		ids[f.ID] = true
	}
}

// LOGGED_LIVE_FEEDS=1 go test ./internal/intelfeed -run Live -v pulls the feeds that need no key.
func TestLiveFeeds(t *testing.T) {
	if os.Getenv("LOGGED_LIVE_FEEDS") == "" {
		t.Skip("set LOGGED_LIVE_FEEDS=1 to pull the real feeds")
	}
	for _, f := range Catalog() {
		if f.Key != "" {
			continue
		}
		items, err := Fetch(context.Background(), nil, f, "")
		if err != nil || len(items) == 0 {
			t.Errorf("%s: %v (%d items)", f.ID, err, len(items))
			continue
		}
		g := Group(func() (s []Sourced) {
			for _, it := range items {
				s = append(s, Sourced{Item: it, Feed: f.ID})
			}
			return
		}(), time.Now())
		t.Logf("%-16s %6d indicators, top threat %q (%d)", f.ID, len(items), g[0].Name, g[0].Count)
	}
}
