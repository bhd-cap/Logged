package collector

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestCloudHeadersConfig(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "c.yaml")
	t.Setenv("CF_SECRET_FOR_TEST", "s3cret")
	t.Setenv("LOGGED_NO_DEFAULT_INPUTS", "1")
	os.WriteFile(path, []byte("cloud:\n  url: https://logged.example.com\n  token: lgc_x\n  headers:\n    CF-Access-Client-Id: abc.access\n    CF-Access-Client-Secret: ${CF_SECRET_FOR_TEST}\nspool: {dir: "+dir+"}\n"), 0o600)
	cfg, err := LoadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Cloud.Headers["CF-Access-Client-Secret"] != "s3cret" || cfg.Cloud.Headers["CF-Access-Client-Id"] != "abc.access" {
		t.Fatalf("headers: %v", cfg.Cloud.Headers)
	}
	// the environment variables a Docker setup uses
	t.Setenv("LOGGED_CF_ACCESS_CLIENT_ID", "env.access")
	cfg, err = LoadConfig(path)
	if err != nil || cfg.Cloud.Headers["CF-Access-Client-Id"] != "env.access" {
		t.Fatalf("env override: %v %v", err, cfg.Cloud.Headers)
	}
	for _, bad := range []map[string]string{{"Authorization": "Bearer x"}, {"bad header": "x"}, {"X-Ok": ""}, {"X-Ok": "a\r\nInjected: 1"}, {"content-length": "1"}} {
		c := *cfg
		c.Cloud.Headers = bad
		if err := c.Validate(); err == nil {
			t.Errorf("should refuse %v", bad)
		}
	}
}

// Every request to the cloud carries the headers: uploads, heartbeats and the
// relay's long-poll. Requests to other hosts don't.
func TestCloudHeadersSent(t *testing.T) {
	var mu sync.Mutex
	seen := map[string]string{}
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen["other"] = r.Header.Get("CF-Access-Client-Secret")
		mu.Unlock()
	}))
	defer other.Close()
	cloud := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen[r.URL.Path] = r.Header.Get("CF-Access-Client-Id") + "|" + r.Header.Get("CF-Access-Client-Secret") + "|" + r.Header.Get("Authorization")
		mu.Unlock()
		if r.URL.Path == "/redirect" {
			http.Redirect(w, r, other.URL+"/x", http.StatusFound)
			return
		}
		w.WriteHeader(204)
	}))
	defer cloud.Close()
	cfg := &Config{Cloud: CloudConfig{URL: cloud.URL, Token: "lgc_x", Headers: map[string]string{"CF-Access-Client-Id": "id.access", "CF-Access-Client-Secret": "sec"}},
		Spool: SpoolConfig{Dir: t.TempDir()}}
	t.Setenv("LOGGED_NO_DEFAULT_INPUTS", "1")
	cfg.defaults()
	c, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c.heartbeat(ctx)
	d := newDirRunner(c)
	d.relay.Store(true)
	go d.relayLoop(ctx)
	req, _ := http.NewRequestWithContext(ctx, "GET", cloud.URL+"/redirect", nil)
	if resp, err := c.http.Do(req); err == nil {
		resp.Body.Close()
	}
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		_, ok := seen["/api/v1/collectors/auth-wait"]
		mu.Unlock()
		if ok {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	cancel()
	mu.Lock()
	defer mu.Unlock()
	for _, p := range []string{"/api/v1/collectors/heartbeat", "/api/v1/collectors/auth-wait"} {
		if !strings.HasPrefix(seen[p], "id.access|sec|Bearer lgc_x") {
			t.Errorf("%s: %q", p, seen[p])
		}
	}
	if v, ok := seen["other"]; !ok || v != "" {
		t.Errorf("a redirect to another host must not carry the headers: %q (reached: %v)", v, ok)
	}
}
