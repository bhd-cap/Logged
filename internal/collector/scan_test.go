package collector

import (
	"compress/gzip"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/bhd-cap/logged/internal/scanner"
)

func TestCollectorRunsRequestedScan(t *testing.T) {
	// a device to find
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			io.WriteString(c, "SSH-2.0-OpenSSH_7.4\r\n")
			time.Sleep(100 * time.Millisecond)
			c.Close()
		}
	}()
	port := ln.Addr().(*net.TCPAddr).Port

	var mu sync.Mutex
	var results []scanner.Result
	failUploads := true
	settings := scanner.Settings{Enabled: true, Targets: []string{"127.0.0.1"}, Ports: strconv.Itoa(port), Interval: "24h", Window: "", SkipUDP: true, TimeoutMS: 500}
	cloud := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+testToken {
			w.WriteHeader(401)
			return
		}
		switch r.URL.Path {
		case "/api/v1/collectors/heartbeat":
			var hb struct {
				ScanVersion int `json:"scan_version"`
				Stats       struct {
					Scan *scanner.Status `json:"scan"`
				} `json:"stats"`
			}
			_ = json.NewDecoder(r.Body).Decode(&hb)
			if hb.Stats.Scan == nil { // the heartbeat always reports scanner state
				w.WriteHeader(400)
				return
			}
			resp := map[string]any{"config_version": 0, "scan_version": 2, "scan_request": "req-1"}
			if hb.ScanVersion != 2 {
				resp["scan"] = settings
			}
			json.NewEncoder(w).Encode(resp)
		case "/api/v1/collectors/scan-results":
			mu.Lock()
			defer mu.Unlock()
			if failUploads { // first attempt fails: the result must be kept and retried
				failUploads = false
				w.WriteHeader(503)
				return
			}
			zr, err := gzip.NewReader(r.Body)
			if err != nil {
				w.WriteHeader(400)
				return
			}
			var res scanner.Result
			if err := json.NewDecoder(zr).Decode(&res); err != nil {
				w.WriteHeader(400)
				return
			}
			results = append(results, res)
			w.WriteHeader(202)
		default:
			w.WriteHeader(200)
		}
	}))
	defer cloud.Close()

	dir := t.TempDir()
	t.Setenv("LOGGED_NO_DEFAULT_INPUTS", "1")
	cfg := &Config{Cloud: CloudConfig{URL: cloud.URL, Token: testToken, FlushInterval: "100ms"}, Spool: SpoolConfig{Dir: dir, MaxBytes: "10MB"},
		Health: HealthConfig{Listen: freePort(t, "tcp")}}
	cfg.defaults()
	c, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	c.scan.tick = 200 * time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { c.Run(ctx); close(done) }()
	defer func() { cancel(); <-done }()

	waitUntil(t, "scan uploaded after one failed attempt", func() bool {
		mu.Lock()
		defer mu.Unlock()
		return len(results) == 1
	})
	mu.Lock()
	res := results[0]
	mu.Unlock()
	waitUntil(t, "retry file removed after the successful upload", func() bool { return !c.scan.status().PendingUpload })
	if res.Requested != "req-1" || res.HostsUp != 1 || len(res.Hosts[0].Services) != 1 || res.Hosts[0].Services[0].Product != "OpenSSH" {
		t.Fatalf("result: %+v", res)
	}
	st := c.scan.status()
	if st.Version != 2 || !st.Enabled || st.HandledRequest != "req-1" || st.LastScanID != res.ScanID || st.LastHostsUp != 1 || st.NextRun.IsZero() || st.PendingUpload {
		t.Fatalf("status: %+v", st)
	}
	// the same request id must not start a second scan; the schedule (24h) is not due
	time.Sleep(600 * time.Millisecond)
	mu.Lock()
	n := len(results)
	mu.Unlock()
	if n != 1 {
		t.Fatalf("scan ran %d times", n)
	}
	// settings and status survive a restart
	c2, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if s := c2.scan.status(); s.Version != 2 || s.LastScanID != res.ScanID || !s.Enabled {
		t.Fatalf("restored status: %+v", s)
	}
}

func TestScanSettingsRejected(t *testing.T) {
	dir := t.TempDir()
	cfg := &Config{Cloud: CloudConfig{URL: "http://127.0.0.1:1", Token: testToken}, Spool: SpoolConfig{Dir: dir}}
	cfg.defaults()
	c, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	bad, _ := json.Marshal(scanner.Settings{Enabled: true, Targets: []string{"8.8.8.8"}}) // public without allow_public
	c.scan.apply(5, bad, "")
	if st := c.scan.status(); st.Version != 0 || st.LastError == "" {
		t.Fatalf("bad settings applied: %+v", st)
	}
	c.scan.apply(6, json.RawMessage("null"), "")
	if st := c.scan.status(); st.Version != 6 || st.Enabled {
		t.Fatalf("null settings should disable: %+v", st)
	}
}
