package collector

import (
	"compress/gzip"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bhd-cap/logged/internal/directory"
)

func TestDirectoryRelayAndSync(t *testing.T) {
	var mu sync.Mutex
	var served bool
	var result directory.AuthResult
	var upload directory.SyncResult
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer tok" {
			w.WriteHeader(401)
			return
		}
		mu.Lock()
		defer mu.Unlock()
		switch r.URL.Path {
		case "/api/v1/collectors/auth-wait":
			if served {
				time.Sleep(50 * time.Millisecond)
				w.WriteHeader(204)
				return
			}
			served = true
			json.NewEncoder(w).Encode(map[string]any{"request": directory.AuthRequest{ID: "job1", Username: "jdoe@corp.example.com", Password: "pw",
				Config: directory.Config{URLs: []string{"ldaps://dc01"}, BaseDN: "DC=corp,DC=example,DC=com"}}})
		case "/api/v1/collectors/auth-result":
			json.NewDecoder(r.Body).Decode(&result)
			w.WriteHeader(204)
		case "/api/v1/collectors/directory":
			gz, _ := gzip.NewReader(r.Body)
			json.NewDecoder(gz).Decode(&upload)
			w.WriteHeader(204)
		default:
			w.WriteHeader(404)
		}
	}))
	defer srv.Close()
	c := &Collector{cfg: &Config{Cloud: CloudConfig{URL: srv.URL, Token: "tok"}}, http: &http.Client{Timeout: 10 * time.Second}}
	d := newDirRunner(c)
	var gotReq directory.AuthRequest
	d.authenticate = func(_ context.Context, rq directory.AuthRequest) directory.AuthResult {
		gotReq = rq
		return directory.AuthResult{ID: rq.ID, OK: true, User: &directory.User{DN: "CN=jdoe", Groups: []string{"Logged-Admins"}}}
	}
	d.sync = func(_ context.Context, j directory.SyncJob) (*directory.SyncResult, error) {
		if j.Password != "svc-pw" {
			t.Errorf("sync job: %+v", j)
		}
		return &directory.SyncResult{Connection: j.Connection, Domain: "corp.example.com", Accounts: []directory.Account{{GUID: "g1", SAM: "jdoe", Enabled: true}}}, nil
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go d.relayLoop(ctx)
	go d.syncLoop(ctx)
	jobs, _ := json.Marshal([]directory.SyncJob{{Connection: "ad-1", BindDN: "CN=svc", Password: "svc-pw", Config: directory.Config{URLs: []string{"ldaps://dc01"}, BaseDN: "DC=corp,DC=example,DC=com"}}})
	d.apply(true, 5, jobs)
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		done := result.ID != "" && upload.Connection != ""
		mu.Unlock()
		if done {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	mu.Lock()
	defer mu.Unlock()
	if gotReq.Password != "pw" || result.ID != "job1" || !result.OK || len(result.User.Groups) != 1 {
		t.Fatalf("relay: %+v %+v", gotReq, result)
	}
	if upload.Connection != "ad-1" || len(upload.Accounts) != 1 || strings.Contains(toJSONString(upload), "svc-pw") {
		t.Fatalf("upload: %+v", upload)
	}
	// the same version doesn't replace the jobs; version 0 clears them
	n := func() int { d.mu.Lock(); defer d.mu.Unlock(); return len(d.jobs) }
	d.apply(false, 5, nil)
	if n() != 1 || d.relay.Load() {
		t.Fatalf("apply same version: %d %v", n(), d.relay.Load())
	}
	d.apply(false, 0, nil)
	if n() != 0 {
		t.Fatal("jobs kept after the connection went away")
	}
}

func toJSONString(v any) string { b, _ := json.Marshal(v); return string(b) }
