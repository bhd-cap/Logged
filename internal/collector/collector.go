package collector

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/bhd-cap/logged/internal/release"
	"github.com/bhd-cap/logged/internal/schema"
)

// Version is set at build time.
var Version = "1.0.0-dev"

// Collector runs inputs and forwards to the cloud.
type Collector struct {
	inputWG  sync.WaitGroup // running inputs
	cfg      *Config
	http     *http.Client
	out      chan schema.RawEvent
	maxSpool int64
	flushInt time.Duration

	received, forwarded, dropped, filtered atomic.Uint64
	lastSendOK                             atomic.Int64
	cloudErr                               atomic.Value // string
	started                                time.Time

	mu            sync.Mutex
	inputs        map[string]*runningInput // name -> input
	managedVer    int
	managedInputs []InputConfig
	sources       map[string]time.Time
	eps           float64
	lastCount     uint64
	lastTick      time.Time
	spoolMu       sync.Mutex
	scan          *scanRunner
	dir           *dirRunner
	upd           *updater
	stop          context.CancelFunc // ends Run (self-update restart)
	restartReq    atomic.Bool
}

type runningInput struct {
	in      *input
	cancel  context.CancelFunc
	managed bool
	err     atomic.Value
}

// New validates config and prepares the spool.
func New(cfg *Config) (*Collector, error) {
	if err := os.MkdirAll(filepath.Join(cfg.Spool.Dir, "spool"), 0o700); err != nil {
		return nil, fmt.Errorf("spool dir: %w", err)
	}
	maxSpool, _ := ParseBytes(cfg.Spool.MaxBytes)
	flush, _ := time.ParseDuration(cfg.Cloud.FlushInterval)
	tr := &http.Transport{Proxy: http.ProxyFromEnvironment, MaxIdleConns: 4, IdleConnTimeout: 90 * time.Second,
		TLSHandshakeTimeout: 15 * time.Second, ForceAttemptHTTP2: true}
	if cfg.Cloud.Proxy != "" {
		pu, err := url.Parse(cfg.Cloud.Proxy)
		if err != nil {
			return nil, fmt.Errorf("cloud.proxy: %w", err)
		}
		tr.Proxy = http.ProxyURL(pu)
	}
	tc := &tls.Config{MinVersion: tls.VersionTLS12, InsecureSkipVerify: cfg.Cloud.InsecureSkipVerify} //nolint:gosec // opt-in for lab use
	if cfg.Cloud.CAFile != "" {
		pem, err := os.ReadFile(cfg.Cloud.CAFile)
		if err != nil {
			return nil, err
		}
		pool, _ := x509.SystemCertPool()
		if pool == nil {
			pool = x509.NewCertPool()
		}
		pool.AppendCertsFromPEM(pem)
		tc.RootCAs = pool
	}
	tr.TLSClientConfig = tc
	c := &Collector{cfg: cfg, http: &http.Client{Transport: tr, Timeout: 60 * time.Second}, out: make(chan schema.RawEvent, 100_000),
		maxSpool: maxSpool, flushInt: flush, inputs: map[string]*runningInput{}, sources: map[string]time.Time{}, started: time.Now()}
	c.cloudErr.Store("")
	// Restore centrally managed config persisted from the last heartbeat.
	if b, err := os.ReadFile(filepath.Join(cfg.Spool.Dir, "managed.yaml")); err == nil {
		var mc managedConfig
		if yaml.Unmarshal(b, &mc) == nil && ValidateInputs(mc.Inputs) == nil {
			c.managedVer, c.managedInputs = mc.Version, mc.Inputs
		}
	}
	c.scan = newScanRunner(c)
	c.dir = newDirRunner(c)
	c.upd = newUpdater(cfg, c.http, Version, release.TrustedKeys(), c.requestRestart)
	return c, nil
}

type managedConfig struct {
	Version int           `yaml:"version"`
	Inputs  []InputConfig `yaml:"inputs"`
}

// requestRestart stops Run so the process exits with ErrRestart.
func (c *Collector) requestRestart() {
	c.restartReq.Store(true)
	c.mu.Lock()
	stop := c.stop
	c.mu.Unlock()
	if stop != nil {
		stop()
	}
}

// Run starts everything and blocks until ctx is cancelled. It returns
// ErrRestart when a self-update needs the process restarted.
func (c *Collector) Run(ctx context.Context) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	c.mu.Lock()
	c.stop = cancel
	c.mu.Unlock()
	if c.restartReq.Load() {
		cancel()
	}
	for _, in := range c.cfg.Inputs {
		c.startInput(ctx, in, false)
	}
	c.mu.Lock()
	managed := append([]InputConfig(nil), c.managedInputs...)
	c.mu.Unlock()
	for _, in := range managed {
		c.startInput(ctx, in, true)
	}
	var wg sync.WaitGroup
	wg.Add(8)
	go func() { defer wg.Done(); c.upd.watchTrial(ctx) }()
	go func() { defer wg.Done(); c.scan.loop(ctx) }()
	go func() { defer wg.Done(); c.dir.relayLoop(ctx) }()
	go func() { defer wg.Done(); c.dir.syncLoop(ctx) }()
	go func() { defer wg.Done(); c.batcher(ctx) }()
	go func() { defer wg.Done(); c.retrier(ctx) }()
	go func() { defer wg.Done(); c.heartbeatLoop(ctx) }()
	go func() { defer wg.Done(); c.healthServer(ctx) }()
	slog.Info("collector running", "version", Version, "cloud", c.cfg.Cloud.URL, "inputs", len(c.cfg.Inputs)+len(managed))
	<-ctx.Done()
	c.mu.Lock()
	for _, ri := range c.inputs {
		ri.cancel()
	}
	c.mu.Unlock()
	c.inputWG.Wait() // inputs save their positions on the way out
	wg.Wait()
	if c.restartReq.Load() {
		return ErrRestart
	}
	return nil
}

func (c *Collector) startInput(ctx context.Context, cfg InputConfig, managed bool) {
	ictx, cancel := context.WithCancel(ctx)
	ri := &runningInput{in: &input{cfg: cfg}, cancel: cancel, managed: managed}
	ri.err.Store("")
	c.mu.Lock()
	c.inputs[cfg.Name] = ri
	c.mu.Unlock()
	c.inputWG.Add(1)
	go func() {
		defer c.inputWG.Done()
		for ictx.Err() == nil {
			err := ri.in.run(ictx, c.emit, c.cfg.Spool.Dir)
			if ictx.Err() != nil {
				return
			}
			if err != nil {
				ri.err.Store(err.Error())
				logInputErr(cfg.Name, err)
			}
			select { // retry (e.g. port still in use after a reload)
			case <-time.After(5 * time.Second):
			case <-ictx.Done():
				return
			}
		}
	}()
}

// emit applies source hints and filters, then queues the event.
func (c *Collector) emit(re schema.RawEvent) {
	c.received.Add(1)
	if re.SourceIP != "" {
		if ip := net.ParseIP(re.SourceIP); ip != nil {
			for i := range c.cfg.Sources {
				s := &c.cfg.Sources[i]
				if (s.ip != nil && s.ip.Equal(ip)) || (s.net != nil && s.net.Contains(ip)) {
					if s.SourceType != "" && re.SourceType == "" {
						re.SourceType = s.SourceType
					}
					if len(s.Fields) > 0 {
						f := make(map[string]string, len(re.Fields)+len(s.Fields))
						for k, v := range re.Fields {
							f[k] = v
						}
						for k, v := range s.Fields {
							f[k] = v
						}
						re.Fields = f
					}
					re.Tags = append(append([]string(nil), re.Tags...), s.Tags...)
					break
				}
			}
		}
		c.mu.Lock()
		if len(c.sources) < 5000 {
			c.sources[re.SourceIP] = time.Now()
		}
		c.mu.Unlock()
	}
	for _, f := range c.cfg.Filters {
		if (f.SourceType == "" || f.SourceType == re.SourceType) && f.re.MatchString(re.Raw) {
			c.filtered.Add(1)
			return
		}
	}
	select {
	case c.out <- re:
	default:
		c.dropped.Add(1)
	}
}

// batcher groups events and sends them (spooling on failure).
func (c *Collector) batcher(ctx context.Context) {
	tick := time.NewTicker(c.flushInt)
	defer tick.Stop()
	batch := make([]schema.RawEvent, 0, c.cfg.Cloud.BatchSize)
	flush := func(final bool) {
		if len(batch) == 0 {
			return
		}
		body, err := encode(batch)
		if err != nil {
			slog.Error("encode batch", "err", err)
			batch = batch[:0]
			return
		}
		n := len(batch)
		batch = batch[:0]
		if final || c.spoolFiles() > 0 {
			// keep ordering: if a backlog exists, append behind it
			c.spool(body, n)
			return
		}
		if err := c.send(ctx, body); err != nil {
			c.spool(body, n)
			return
		}
		c.forwarded.Add(uint64(n))
	}
	for {
		select {
		case re := <-c.out:
			batch = append(batch, re)
			if len(batch) >= c.cfg.Cloud.BatchSize {
				flush(false)
			}
		case <-tick.C:
			flush(false)
		case <-ctx.Done():
			for {
				select {
				case re := <-c.out:
					batch = append(batch, re)
					if len(batch) >= c.cfg.Cloud.BatchSize {
						flush(true)
					}
				default:
					flush(true)
					return
				}
			}
		}
	}
}

func encode(batch []schema.RawEvent) ([]byte, error) {
	var buf bytes.Buffer
	zw, _ := gzip.NewWriterLevel(&buf, gzip.BestSpeed)
	enc := json.NewEncoder(zw)
	for i := range batch {
		if err := enc.Encode(&batch[i]); err != nil {
			return nil, err
		}
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

var errPermanent = errors.New("permanent rejection")

func (c *Collector) send(ctx context.Context, body []byte) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(c.cfg.Cloud.URL, "/")+"/api/v1/ingest/collector", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.cfg.Cloud.Token)
	req.Header.Set("Content-Type", "application/x-ndjson")
	req.Header.Set("Content-Encoding", "gzip")
	req.Header.Set("User-Agent", "logged-collector/"+Version)
	resp, err := c.http.Do(req)
	if err != nil {
		c.cloudErr.Store(err.Error())
		return err
	}
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	resp.Body.Close()
	switch {
	case resp.StatusCode == 200:
		c.lastSendOK.Store(time.Now().Unix())
		c.cloudErr.Store("")
		return nil
	case resp.StatusCode == 400 || resp.StatusCode == 413:
		c.cloudErr.Store(fmt.Sprintf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(b))))
		return errPermanent
	default:
		msg := fmt.Sprintf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(b)))
		if resp.StatusCode == 401 || resp.StatusCode == 403 {
			msg += " (check the collector token / tenant status)"
		}
		c.cloudErr.Store(msg)
		return errors.New(msg)
	}
}

// --- disk spool: files named <unixnano>-<events>.ndjson.gz

func (c *Collector) spoolDir() string { return filepath.Join(c.cfg.Spool.Dir, "spool") }

func (c *Collector) spool(body []byte, n int) {
	c.spoolMu.Lock()
	defer c.spoolMu.Unlock()
	name := filepath.Join(c.spoolDir(), fmt.Sprintf("%020d-%d.ndjson.gz", time.Now().UnixNano(), n))
	tmp := name + ".tmp"
	if err := os.WriteFile(tmp, body, 0o600); err != nil {
		slog.Error("spool write failed; events dropped", "events", n, "err", err)
		c.dropped.Add(uint64(n))
		return
	}
	_ = os.Rename(tmp, name)
	c.enforceSpoolLimit()
}

type spoolFile struct {
	path   string
	size   int64
	events int
}

func (c *Collector) listSpool() []spoolFile {
	ents, _ := os.ReadDir(c.spoolDir())
	var out []spoolFile
	for _, e := range ents {
		if !strings.HasSuffix(e.Name(), ".ndjson.gz") {
			continue
		}
		fi, err := e.Info()
		if err != nil {
			continue
		}
		n := 0
		if parts := strings.SplitN(strings.TrimSuffix(e.Name(), ".ndjson.gz"), "-", 2); len(parts) == 2 {
			n, _ = strconv.Atoi(parts[1])
		}
		out = append(out, spoolFile{filepath.Join(c.spoolDir(), e.Name()), fi.Size(), n})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].path < out[j].path })
	return out
}

func (c *Collector) spoolFiles() int { return len(c.listSpool()) }

func (c *Collector) spoolBytes() int64 {
	var t int64
	for _, f := range c.listSpool() {
		t += f.size
	}
	return t
}

// enforceSpoolLimit drops the oldest files beyond max_bytes (caller holds spoolMu).
func (c *Collector) enforceSpoolLimit() {
	files := c.listSpool()
	var total int64
	for _, f := range files {
		total += f.size
	}
	for i := 0; total > c.maxSpool && i < len(files); i++ {
		if os.Remove(files[i].path) == nil {
			total -= files[i].size
			c.dropped.Add(uint64(files[i].events))
			slog.Warn("spool full: dropped oldest batch", "file", filepath.Base(files[i].path), "events", files[i].events)
		}
	}
}

// retrier drains the spool oldest-first with exponential backoff.
func (c *Collector) retrier(ctx context.Context) {
	backoff := 2 * time.Second
	for {
		select {
		case <-ctx.Done():
			return
		case <-time.After(backoff):
		}
		files := c.listSpool()
		if len(files) == 0 {
			backoff = 2 * time.Second
			continue
		}
		sent := 0
		for _, f := range files {
			body, err := os.ReadFile(f.path)
			if err != nil {
				continue
			}
			err = c.send(ctx, body)
			if errors.Is(err, errPermanent) {
				slog.Error("cloud rejected spooled batch permanently; discarding", "file", filepath.Base(f.path))
				c.dropped.Add(uint64(f.events))
				_ = os.Remove(f.path)
				continue
			}
			if err != nil {
				break
			}
			c.spoolMu.Lock()
			_ = os.Remove(f.path)
			c.spoolMu.Unlock()
			c.forwarded.Add(uint64(f.events))
			sent++
			if ctx.Err() != nil {
				return
			}
		}
		if sent == 0 {
			backoff = min(backoff*2, time.Minute)
		} else {
			backoff = 200 * time.Millisecond
		}
	}
}

// --- heartbeat + centrally managed inputs

func (c *Collector) stats() map[string]any {
	c.mu.Lock()
	now := time.Now()
	if c.lastTick.IsZero() {
		c.lastTick = c.started
	}
	if d := now.Sub(c.lastTick).Seconds(); d >= 5 {
		cur := c.received.Load()
		c.eps = 0.5*c.eps + 0.5*float64(cur-c.lastCount)/d
		c.lastCount, c.lastTick = cur, now
	}
	var ins []map[string]any
	names := make([]string, 0, len(c.inputs))
	for n := range c.inputs {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		ri := c.inputs[n]
		ins = append(ins, map[string]any{"name": n, "type": ri.in.cfg.Type, "listen": firstNonEmpty(ri.in.cfg.Listen, ri.in.cfg.Path),
			"events": ri.in.events.Load(), "errors": ri.in.errors.Load(), "managed": ri.managed, "last_error": ri.err.Load()})
	}
	var srcs []string
	for ip, t := range c.sources {
		if now.Sub(t) < 15*time.Minute {
			srcs = append(srcs, ip)
		} else {
			delete(c.sources, ip)
		}
	}
	sort.Strings(srcs)
	eps := c.eps
	ver := c.managedVer
	c.mu.Unlock()
	return map[string]any{"received": c.received.Load(), "forwarded": c.forwarded.Load(), "dropped": c.dropped.Load(), "filtered": c.filtered.Load(),
		"spooled_bytes": c.spoolBytes(), "spool_files": c.spoolFiles(), "eps": eps, "uptime_sec": int64(now.Sub(c.started).Seconds()),
		"inputs": ins, "sources": srcs, "config_version": ver, "queue": len(c.out), "scan": c.scan.status()}
}

func (c *Collector) heartbeatLoop(ctx context.Context) {
	c.heartbeat(ctx)
	t := time.NewTicker(30 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			c.heartbeat(ctx)
		}
	}
}

func localIP() string {
	conn, err := net.Dial("udp", "192.0.2.1:9")
	if err != nil {
		return ""
	}
	defer conn.Close()
	return hostOf(conn.LocalAddr())
}

func (c *Collector) heartbeat(ctx context.Context) {
	host, _ := os.Hostname()
	st := c.stats()
	c.mu.Lock()
	ver := c.managedVer
	c.mu.Unlock()
	c.scan.mu.Lock()
	scanVer := c.scan.version
	c.scan.mu.Unlock()
	c.dir.mu.Lock()
	dirVer := c.dir.version
	c.dir.mu.Unlock()
	body, _ := json.Marshal(map[string]any{"version": Version, "hostname": host, "ip": localIP(), "config_version": ver, "scan_version": scanVer,
		"directory_version": dirVer, "stats": st, "os": runtime.GOOS, "arch": runtime.GOARCH, "update": c.upd.status()})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(c.cfg.Cloud.URL, "/")+"/api/v1/collectors/heartbeat", bytes.NewReader(body))
	if err != nil {
		return
	}
	req.Header.Set("Authorization", "Bearer "+c.cfg.Cloud.Token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.http.Do(req)
	if err != nil {
		c.cloudErr.Store("heartbeat: " + err.Error())
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
		c.cloudErr.Store(fmt.Sprintf("heartbeat HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(b))))
		return
	}
	var hr struct {
		ConfigVersion int             `json:"config_version"`
		Config        *string         `json:"config"`
		ScanVersion   int             `json:"scan_version"`
		Scan          json.RawMessage `json:"scan"`
		ScanRequest   string          `json:"scan_request"`
		AuthRelay     bool            `json:"auth_relay"`
		DirVersion    int             `json:"directory_version"`
		Directory     json.RawMessage `json:"directory"`
		Update        *updateOffer    `json:"update"`
	}
	c.upd.heartbeatOK() // the headend has this heartbeat: a new version's trial is over
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&hr); err != nil {
		return
	}
	c.upd.offer(ctx, hr.Update)
	c.dir.apply(hr.AuthRelay, hr.DirVersion, hr.Directory)
	if hr.ScanVersion > 0 {
		c.scan.apply(hr.ScanVersion, hr.Scan, hr.ScanRequest)
	}
	if hr.Config == nil || hr.ConfigVersion == ver {
		return
	}
	c.applyManaged(ctx, hr.ConfigVersion, *hr.Config)
}

// applyManaged replaces centrally managed inputs (local inputs are untouched).
func (c *Collector) applyManaged(ctx context.Context, version int, src string) {
	var doc struct {
		Inputs []InputConfig `yaml:"inputs"`
	}
	if err := yaml.Unmarshal([]byte(src), &doc); err != nil {
		slog.Error("managed config rejected", "err", err)
		return
	}
	if err := ValidateInputs(doc.Inputs); err != nil {
		slog.Error("managed config rejected", "err", err)
		return
	}
	c.mu.Lock()
	for name, ri := range c.inputs {
		if ri.managed {
			ri.cancel()
			delete(c.inputs, name)
		}
	}
	local := map[string]bool{}
	for n := range c.inputs {
		local[n] = true
	}
	c.managedVer, c.managedInputs = version, doc.Inputs
	c.mu.Unlock()
	time.Sleep(500 * time.Millisecond) // let sockets close before rebinding
	for _, in := range doc.Inputs {
		if local[in.Name] {
			in.Name = "managed-" + in.Name
		}
		c.startInput(ctx, in, true)
	}
	b, _ := yaml.Marshal(managedConfig{Version: version, Inputs: doc.Inputs})
	_ = os.WriteFile(filepath.Join(c.cfg.Spool.Dir, "managed.yaml"), b, 0o600)
	slog.Info("applied centrally managed inputs", "version", version, "inputs", len(doc.Inputs))
}

// --- health endpoints (for Zabbix HTTP agent items, Docker healthchecks, Prometheus)

func (c *Collector) healthServer(ctx context.Context) {
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("ok"))
	})
	mux.HandleFunc("/status", func(w http.ResponseWriter, r *http.Request) {
		st := c.stats()
		st["version"] = Version
		st["update"] = c.upd.status()
		st["cloud_url"] = c.cfg.Cloud.URL
		st["cloud_error"] = c.cloudErr.Load()
		last := c.lastSendOK.Load()
		st["last_send_ok"] = last
		st["cloud_ok"] = last > 0 && time.Since(time.Unix(last, 0)) < 5*time.Minute
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(st)
	})
	mux.HandleFunc("/metrics", func(w http.ResponseWriter, r *http.Request) {
		st := c.stats()
		w.Header().Set("Content-Type", "text/plain; version=0.0.4")
		for _, k := range []string{"received", "forwarded", "dropped", "filtered"} {
			fmt.Fprintf(w, "# TYPE logged_collector_%s_total counter\nlogged_collector_%s_total %v\n", k, k, st[k])
		}
		fmt.Fprintf(w, "logged_collector_spool_bytes %v\nlogged_collector_spool_files %v\nlogged_collector_eps %.2f\nlogged_collector_queue %v\n",
			st["spooled_bytes"], st["spool_files"], st["eps"], st["queue"])
	})
	srv := &http.Server{Addr: c.cfg.Health.Listen, Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	go func() { <-ctx.Done(); srv.Close() }()
	if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		slog.Error("health server", "err", err)
	}
}
