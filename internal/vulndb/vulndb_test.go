package vulndb

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

func TestLookupSortsCachesAndHandlesMisses(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		switch r.URL.Query().Get("cpe23") {
		case "cpe:2.3:a:openbsd:openssh:7.4":
			w.Write([]byte(`{"cves":[
				{"cve_id":"CVE-2018-15473","summary":"user enumeration","cvss":5.3,"epss":0.9,"kev":false},
				{"cve_id":"CVE-2023-38408","summary":"agent RCE","cvss":9.8,"epss":0.3,"kev":false},
				{"cve_id":"CVE-2021-41617","summary":"privilege escalation","cvss":7.0,"epss":0.01,"kev":true}]}`))
		case "cpe:2.3:a:openbsd:openssh:9.9":
			w.WriteHeader(404)
			w.Write([]byte(`{"detail":"No CVEs found"}`))
		default:
			w.WriteHeader(500)
		}
	}))
	defer srv.Close()
	c := New(srv.URL)
	c.Gap = 0
	ctx := context.Background()
	got, err := c.Lookup(ctx, "cpe:2.3:a:openbsd:openssh:7.4")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 3 || got[0].ID != "CVE-2021-41617" || got[1].ID != "CVE-2023-38408" {
		t.Fatalf("order: %+v", got)
	}
	if _, err := c.Lookup(ctx, "cpe:2.3:a:openbsd:openssh:7.4"); err != nil || calls.Load() != 1 {
		t.Fatalf("cache: calls=%d err=%v", calls.Load(), err)
	}
	if got, err := c.Lookup(ctx, "cpe:2.3:a:openbsd:openssh:9.9"); err != nil || len(got) != 0 {
		t.Fatalf("404 should be no CVEs: %v %v", got, err)
	}
	if _, err := c.Lookup(ctx, "cpe:2.3:a:x:y:1"); err == nil {
		t.Fatal("server error should surface")
	}
	if _, err := c.Lookup(ctx, "openssh"); err == nil {
		t.Fatal("unversioned name should be refused")
	}
}
