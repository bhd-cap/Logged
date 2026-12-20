package collector

import (
	"bufio"
	"compress/gzip"
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bhd-cap/logged/internal/schema"
)

type fakeCloud struct {
	mu       sync.Mutex
	events   []schema.RawEvent
	down     atomic.Bool
	config   string
	cfgVer   int
	beats    atomic.Int32
	srv      *httptest.Server
	tokenBad bool
}

func newFakeCloud() *fakeCloud {
	f := &fakeCloud{}
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+testToken {
			w.WriteHeader(401)
			return
		}
		switch r.URL.Path {
		case "/api/v1/ingest/collector":
			if f.down.Load() {
				w.WriteHeader(503)
				return
			}
			zr, err := gzip.NewReader(r.Body)
			if err != nil {
				w.WriteHeader(400)
				return
			}
			sc := bufio.NewScanner(zr)
			sc.Buffer(make([]byte, 1<<20), 1<<22)
			f.mu.Lock()
			for sc.Scan() {
				var re schema.RawEvent
				_ = json.Unmarshal(sc.Bytes(), &re)
				f.events = append(f.events, re)
			}
			f.mu.Unlock()
			w.Write([]byte(`{"accepted":1}`))
		case "/api/v1/collectors/heartbeat":
			f.beats.Add(1)
			var hb map[string]any
			_ = json.NewDecoder(r.Body).Decode(&hb)
			resp := map[string]any{"config_version": f.cfgVer}
			if int(hb["config_version"].(float64)) != f.cfgVer {
				resp["config"] = f.config
			}
			json.NewEncoder(w).Encode(resp)
		}
	}))
	return f
}

func (f *fakeCloud) count(pred func(schema.RawEvent) bool) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, e := range f.events {
		if pred(e) {
			n++
		}
	}
	return n
}

const testToken = "lgc_abcdef12_" + "000000000000000000000000000000000000000000000000"

func freePort(t *testing.T, network string) string {
	t.Helper()
	if network == "udp" {
		pc, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer pc.Close()
		return pc.LocalAddr().String()
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().String()
}

func waitUntil(t *testing.T, what string, fn func() bool) {
	t.Helper()
	for i := 0; i < 100; i++ {
		if fn() {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("timeout waiting for %s", what)
}

func TestCollectorEndToEnd(t *testing.T) {
	cloud := newFakeCloud()
	defer cloud.srv.Close()
	dir := t.TempDir()
	udp, tcp, nf, health, managedUDP := freePort(t, "udp"), freePort(t, "tcp"), freePort(t, "udp"), freePort(t, "tcp"), freePort(t, "udp")
	logFile := filepath.Join(dir, "eve.json")
	os.WriteFile(logFile, []byte(`{"old":"line"}`+"\n"), 0o644)
	cloud.cfgVer = 3
	cloud.config = fmt.Sprintf("inputs:\n  - name: managed-udp\n    type: syslog\n    protocol: udp\n    listen: %s\n    source_type: fortinet\n", managedUDP)
	cfg := &Config{
		Cloud:  CloudConfig{URL: cloud.srv.URL, Token: testToken, FlushInterval: "100ms", BatchSize: 500},
		Spool:  SpoolConfig{Dir: dir, MaxBytes: "50MB"},
		Health: HealthConfig{Listen: health},
		Inputs: []InputConfig{
			{Name: "udp", Type: "syslog", Protocol: "udp", Listen: udp, Fields: map[string]string{"site": "HQ"}},
			{Name: "tcp", Type: "syslog", Protocol: "tcp", Listen: tcp},
			{Name: "nf", Type: "netflow", Listen: nf},
			{Name: "eve", Type: "file", Path: logFile, Format: "json", SourceType: "suricata"},
		},
		Sources: []SourceHint{{Match: "127.0.0.0/8", SourceType: "checkpoint", Tags: []string{"lab"}}},
		Filters: []FilterRule{{DropRegex: `NOISE`}},
	}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	c, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { c.Run(ctx); close(done) }()
	time.Sleep(300 * time.Millisecond)

	// UDP syslog (two messages in one datagram) + a filtered message
	u, _ := net.Dial("udp", udp)
	u.Write([]byte("<134>Dec 18 10:00:00 fw1 msg one\n<134>Dec 18 10:00:01 fw1 msg two"))
	u.Write([]byte("<134>Dec 18 10:00:02 fw1 NOISE should be dropped"))
	u.Close()
	// TCP: octet-counting then newline framing on the same connection
	tc, _ := net.Dial("tcp", tcp)
	m1 := "<14>1 2026-12-18T10:00:00Z host app - - - octet framed"
	fmt.Fprintf(tc, "%d %s", len(m1), m1)
	fmt.Fprint(tc, "<14>Dec 18 10:00:00 host app: newline framed\n")
	tc.Close()
	// NetFlow v5 packet with one record
	var p []byte
	p = binary.BigEndian.AppendUint16(p, 5)
	p = binary.BigEndian.AppendUint16(p, 1)
	p = binary.BigEndian.AppendUint32(p, 1000)
	p = binary.BigEndian.AppendUint32(p, uint32(time.Now().Unix()))
	p = append(p, make([]byte, 12)...)
	rec := make([]byte, 48)
	copy(rec[0:4], net.ParseIP("10.0.0.9").To4())
	copy(rec[4:8], net.ParseIP("8.8.4.4").To4())
	binary.BigEndian.PutUint16(rec[34:36], 53)
	rec[38] = 17
	n, _ := net.Dial("udp", nf)
	n.Write(append(p, rec...))
	n.Close()
	// File tail: only new lines (existing content skipped on first sight)
	time.Sleep(1200 * time.Millisecond)
	f, _ := os.OpenFile(logFile, os.O_APPEND|os.O_WRONLY, 0o644)
	f.WriteString(`{"event_type":"alert","src_ip":"10.0.0.1"}` + "\n")
	f.Close()

	waitUntil(t, "first events", func() bool { return cloud.count(func(schema.RawEvent) bool { return true }) >= 6 })
	if got := cloud.count(func(e schema.RawEvent) bool { return strings.Contains(e.Raw, "NOISE") }); got != 0 {
		t.Fatal("filter did not drop")
	}
	if cloud.count(func(e schema.RawEvent) bool { return e.Raw == m1 }) != 1 {
		t.Fatal("octet-counted message missing")
	}
	if cloud.count(func(e schema.RawEvent) bool { return strings.HasSuffix(e.Raw, "newline framed") }) != 1 {
		t.Fatal("newline-framed message missing")
	}
	if cloud.count(func(e schema.RawEvent) bool { return e.Format == "flow" && strings.Contains(e.Raw, `"dport":53`) }) != 1 {
		t.Fatal("netflow record missing")
	}
	if cloud.count(func(e schema.RawEvent) bool { return e.SourceType == "suricata" && strings.Contains(e.Raw, "alert") }) != 1 {
		t.Fatal("tailed line missing")
	}
	if cloud.count(func(e schema.RawEvent) bool { return strings.Contains(e.Raw, `"old"`) }) != 0 {
		t.Fatal("pre-existing file content was re-sent")
	}
	if cloud.count(func(e schema.RawEvent) bool {
		return e.SourceType == "checkpoint" && e.Fields["site"] == "HQ" && len(e.Tags) == 1
	}) < 2 {
		t.Fatal("source hint / fields not applied")
	}

	// Managed config from heartbeat opens a new listener
	waitUntil(t, "managed input", func() bool {
		mu, err := net.Dial("udp", managedUDP)
		if err != nil {
			return false
		}
		mu.Write([]byte("<134>managed input works"))
		mu.Close()
		return cloud.count(func(e schema.RawEvent) bool { return strings.Contains(e.Raw, "managed input works") }) > 0
	})
	if _, err := os.Stat(filepath.Join(dir, "managed.yaml")); err != nil {
		t.Fatal("managed config not persisted")
	}

	// Cloud outage → spool; recovery → drain in order
	cloud.down.Store(true)
	u2, _ := net.Dial("udp", udp)
	for i := 0; i < 50; i++ {
		fmt.Fprintf(u2, "<134>outage event %d", i)
		time.Sleep(2 * time.Millisecond)
	}
	u2.Close()
	waitUntil(t, "spool", func() bool { return c.spoolFiles() > 0 })
	cloud.down.Store(false)
	waitUntil(t, "drain", func() bool {
		return cloud.count(func(e schema.RawEvent) bool { return strings.Contains(e.Raw, "outage event") }) == 50 && c.spoolFiles() == 0
	})

	// Status endpoint for Zabbix
	resp, err := http.Get("http://" + health + "/status")
	if err != nil {
		t.Fatal(err)
	}
	var st map[string]any
	json.NewDecoder(resp.Body).Decode(&st)
	resp.Body.Close()
	if st["cloud_ok"] != true || st["forwarded"].(float64) < 58 || st["filtered"].(float64) != 1 {
		t.Fatalf("status %v", st)
	}
	cancel()
	<-done
}

func TestShutdownSpoolsPending(t *testing.T) {
	cloud := newFakeCloud()
	defer cloud.srv.Close()
	cloud.down.Store(true)
	dir := t.TempDir()
	udp := freePort(t, "udp")
	cfg := &Config{Cloud: CloudConfig{URL: cloud.srv.URL, Token: testToken, FlushInterval: "1h", BatchSize: 10000},
		Spool: SpoolConfig{Dir: dir, MaxBytes: "1MB"}, Health: HealthConfig{Listen: freePort(t, "tcp")},
		Inputs: []InputConfig{{Name: "udp", Type: "syslog", Protocol: "udp", Listen: udp}}}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	c, _ := New(cfg)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { c.Run(ctx); close(done) }()
	time.Sleep(200 * time.Millisecond)
	u, _ := net.Dial("udp", udp)
	for i := 0; i < 20; i++ {
		fmt.Fprintf(u, "<134>pending %d", i)
	}
	u.Close()
	waitUntil(t, "received", func() bool { return c.received.Load() == 20 })
	cancel()
	<-done
	files := c.listSpool()
	if len(files) != 1 || files[0].events != 20 {
		t.Fatalf("expected pending batch spooled on shutdown, got %+v", files)
	}
}

func TestConfigValidation(t *testing.T) {
	for name, cfg := range map[string]Config{
		"no token":   {Cloud: CloudConfig{URL: "https://x"}},
		"bad token":  {Cloud: CloudConfig{URL: "https://x", Token: "lgd_x"}},
		"dup listen": {Cloud: CloudConfig{URL: "https://x", Token: testToken}, Inputs: []InputConfig{{Type: "syslog", Protocol: "udp", Listen: ":514"}, {Type: "netflow", Listen: ":514"}}},
		"tls no key": {Cloud: CloudConfig{URL: "https://x", Token: testToken}, Inputs: []InputConfig{{Type: "syslog", Protocol: "tls", Listen: ":6514"}}},
		"bad cidr":   {Cloud: CloudConfig{URL: "https://x", Token: testToken}, Inputs: DefaultInputs(), Sources: []SourceHint{{Match: "10.0.0.0/33"}}},
	} {
		c := cfg
		c.defaults()
		if err := c.Validate(); err == nil {
			t.Errorf("%s: expected error", name)
		}
	}
	if n, _ := ParseBytes("1.5GB"); n != 1610612736 {
		t.Fatal(n)
	}
}
