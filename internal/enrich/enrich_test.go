package enrich

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
)

func TestRDAPOwners(t *testing.T) {
	var calls atomic.Int32
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		switch {
		case r.URL.Path == "/ipv4.json":
			// the registry directory, pointed at this server
			b, _ := os.ReadFile("testdata/iana-ipv4.json")
			s := strings.NewReplacer("https://rdap.arin.net/registry/", srv.URL+"/arin/", "https://rdap.db.ripe.net/", srv.URL+"/ripe/",
				"https://rdap.apnic.net/", srv.URL+"/apnic/").Replace(string(b))
			if !strings.Contains(s, "185.0.0.0/8") {
				s = strings.Replace(s, `"services":[`, `"services":[[["185.0.0.0/8"],["`+srv.URL+`/ripe/"]],`, 1)
			}
			w.Write([]byte(s))
		case r.URL.Path == "/arin/ip/8.8.8.8":
			b, _ := os.ReadFile("testdata/arin-8.8.8.8.json")
			w.Write(b)
		case r.URL.Path == "/ripe/ip/185.220.101.1":
			b, _ := os.ReadFile("testdata/ripe-185.220.101.1.json")
			w.Write(b)
		default:
			w.WriteHeader(404)
		}
	}))
	defer srv.Close()
	r := NewRDAP()
	r.Bootstrap = srv.URL
	ctx := context.Background()
	g, err := r.Lookup(ctx, "8.8.8.8")
	if err != nil {
		t.Fatal(err)
	}
	if g.Org != "Google LLC" || g.Range != "8.8.8.0/24" || g.AbuseEmail != "network-abuse@google.com" || g.Registry != "arin" || g.Registered.IsZero() {
		t.Fatalf("arin: %+v", g)
	}
	if c := Classify(g); c.Kind != KindCloud || c.Name != "Google" {
		t.Fatalf("classify google: %+v", c)
	}
	// RIPE: the organisation, not the maintainer object; abuse contact from the abuse role
	tor, err := r.Lookup(ctx, "185.220.101.1")
	if err != nil {
		t.Fatal(err)
	}
	if tor.Org != "Artikel10 e.V." || tor.Country != "DE" || tor.AbuseEmail != "abuse@artikel10.org" || tor.Range != "185.220.101.0/27" || tor.Registry != "ripe" {
		t.Fatalf("ripe: %+v", tor)
	}
	// cached: no more requests
	n := calls.Load()
	if _, err := r.Lookup(ctx, "8.8.8.8"); err != nil || calls.Load() != n {
		t.Fatalf("not cached: %d -> %d", n, calls.Load())
	}
	if o, ok := r.Cached("185.220.101.1"); !ok || o.Org == "" {
		t.Fatal("Cached")
	}
	// private addresses aren't looked up
	if o, err := r.Lookup(ctx, "10.1.2.3"); o != nil || err != nil {
		t.Fatalf("private: %v %v", o, err)
	}
	if _, err := r.Lookup(ctx, "not-an-ip"); err == nil {
		t.Fatal("bad input accepted")
	}
}

func TestClassifyAndPrivate(t *testing.T) {
	for org, kind := range map[string]string{"Microsoft Corporation": KindCloud, "DigitalOcean, LLC": KindHosting, "Cloudflare, Inc.": KindCDN,
		"Hetzner Online GmbH": KindHosting, "Comcast Cable Communications": KindOther, "Apple Inc.": KindSaaS} {
		if c := Classify(&Owner{Org: org}); c.Kind != kind {
			t.Errorf("%s: %q", org, c.Kind)
		}
	}
	for ip, want := range map[string]bool{"10.0.0.1": true, "192.168.1.1": true, "172.16.5.4": true, "100.64.1.1": true, "8.8.8.8": false, "203.0.113.5": false, "fe80::1": true} {
		if Private(ip) != want {
			t.Errorf("%s private=%v", ip, !want)
		}
	}
}
