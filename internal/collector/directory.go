package collector

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/bhd-cap/logged/internal/directory"
	"github.com/bhd-cap/logged/internal/enrich"
)

// dirRunner does the collector's Active Directory work for the cloud:
// checking sign-ins (a long-poll the cloud hands passwords to, one at a
// time, held only in memory) and syncing directories on a schedule.
type dirRunner struct {
	c       *Collector
	relay   atomic.Bool
	mu      sync.Mutex
	version int
	jobs    []directory.SyncJob
	lastRun map[string]time.Time
	changed chan struct{}
	// for tests
	authenticate func(context.Context, directory.AuthRequest) directory.AuthResult
	lookupNames  func(context.Context, enrich.DNSRequest) enrich.DNSResult
	sync         func(context.Context, directory.SyncJob) (*directory.SyncResult, error)
}

func newDirRunner(c *Collector) *dirRunner {
	return &dirRunner{c: c, lastRun: map[string]time.Time{}, changed: make(chan struct{}, 1), authenticate: directory.Check, sync: directory.Sync, lookupNames: enrich.ResolveAll}
}

// apply takes the heartbeat's answer.
func (d *dirRunner) apply(relay bool, version int, raw json.RawMessage) {
	d.relay.Store(relay)
	d.mu.Lock()
	defer d.mu.Unlock()
	if version == 0 { // no directory work for this collector (any more)
		d.version, d.jobs = 0, nil
		return
	}
	if raw == nil || version == d.version {
		return
	}
	var jobs []directory.SyncJob
	if string(raw) != "null" {
		if err := json.Unmarshal(raw, &jobs); err != nil {
			slog.Error("directory sync settings rejected", "err", err)
			return
		}
	}
	d.version, d.jobs = version, jobs
	d.lastRun = map[string]time.Time{} // new settings: sync now
	select {
	case d.changed <- struct{}{}:
	default:
	}
}

func (d *dirRunner) url(path string) string {
	return strings.TrimRight(d.c.cfg.Cloud.URL, "/") + path
}

// relayLoop keeps a long-poll open while the cloud wants sign-ins relayed.
func (d *dirRunner) relayLoop(ctx context.Context) {
	hc := &http.Client{Timeout: 40 * time.Second, Transport: d.c.http.Transport}
	for ctx.Err() == nil {
		if !d.relay.Load() {
			select {
			case <-ctx.Done():
				return
			case <-time.After(2 * time.Second):
			}
			continue
		}
		req, _ := http.NewRequestWithContext(ctx, "GET", d.url("/api/v1/collectors/auth-wait"), nil)
		req.Header.Set("Authorization", "Bearer "+d.c.cfg.Cloud.Token)
		resp, err := hc.Do(req)
		if err != nil {
			if ctx.Err() == nil {
				slog.Warn("sign-in relay: cloud unreachable", "err", err)
				time.Sleep(3 * time.Second)
			}
			continue
		}
		var body struct {
			Request *directory.AuthRequest `json:"request"`
			DNS     *enrich.DNSRequest     `json:"dns"`
		}
		if resp.StatusCode == 200 {
			_ = json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&body)
		}
		resp.Body.Close()
		switch {
		case resp.StatusCode == 403:
			d.relay.Store(false) // no longer assigned; the heartbeat will say if that changes
		case resp.StatusCode != 200 && resp.StatusCode != 204:
			time.Sleep(3 * time.Second)
		}
		if body.Request != nil {
			go d.answer(ctx, *body.Request)
		}
		if body.DNS != nil {
			go d.resolve(ctx, *body.DNS)
		}
	}
}

// answer checks one sign-in and posts the result.
func (d *dirRunner) answer(ctx context.Context, req directory.AuthRequest) {
	actx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	res := d.authenticate(actx, req)
	req.Password = ""
	if !res.OK {
		slog.Info("sign-in refused by the directory", "user", req.Username, "code", res.Code)
	}
	b, _ := json.Marshal(res)
	hreq, _ := http.NewRequestWithContext(ctx, "POST", d.url("/api/v1/collectors/auth-result"), bytes.NewReader(b))
	hreq.Header.Set("Authorization", "Bearer "+d.c.cfg.Cloud.Token)
	hreq.Header.Set("Content-Type", "application/json")
	if resp, err := d.c.http.Do(hreq); err == nil {
		resp.Body.Close()
	} else {
		slog.Warn("sign-in relay: couldn't post the result", "err", err)
	}
}

// resolve names internal addresses with the client's DNS servers.
func (d *dirRunner) resolve(ctx context.Context, req enrich.DNSRequest) {
	rctx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	res := d.lookupNames(rctx, req)
	b, _ := json.Marshal(res)
	hreq, _ := http.NewRequestWithContext(ctx, "POST", d.url("/api/v1/collectors/dns-result"), bytes.NewReader(b))
	hreq.Header.Set("Authorization", "Bearer "+d.c.cfg.Cloud.Token)
	hreq.Header.Set("Content-Type", "application/json")
	if resp, err := d.c.http.Do(hreq); err == nil {
		resp.Body.Close()
	}
}

// syncLoop runs each directory sync on its interval.
func (d *dirRunner) syncLoop(ctx context.Context) {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		d.mu.Lock()
		var due []directory.SyncJob
		for _, j := range d.jobs {
			every := time.Duration(max(1, j.IntervalHours)) * time.Hour
			if time.Since(d.lastRun[j.Connection]) >= every {
				due = append(due, j)
				d.lastRun[j.Connection] = time.Now()
			}
		}
		d.mu.Unlock()
		for _, j := range due {
			d.runSync(ctx, j)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-d.changed:
		}
	}
}

func (d *dirRunner) runSync(ctx context.Context, j directory.SyncJob) {
	sctx, cancel := context.WithTimeout(ctx, 30*time.Minute)
	defer cancel()
	start := time.Now()
	res, err := d.sync(sctx, j)
	if err != nil {
		slog.Warn("directory sync failed", "connection", j.Connection, "err", err)
		res = &directory.SyncResult{Connection: j.Connection, Error: err.Error()}
	} else {
		slog.Info("directory synced", "connection", j.Connection, "domain", res.Domain, "accounts", len(res.Accounts), "took", time.Since(start).Round(time.Millisecond))
	}
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	_ = json.NewEncoder(gz).Encode(res)
	_ = gz.Close()
	req, _ := http.NewRequestWithContext(ctx, "POST", d.url("/api/v1/collectors/directory"), &buf)
	req.Header.Set("Authorization", "Bearer "+d.c.cfg.Cloud.Token)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Content-Encoding", "gzip")
	resp, err := d.c.http.Do(req)
	if err != nil {
		slog.Warn("directory sync upload failed", "err", err)
		d.retrySoon(j.Connection)
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 300))
		slog.Warn("directory sync upload refused", "status", resp.StatusCode, "body", strings.TrimSpace(string(b)))
		if resp.StatusCode >= 500 {
			d.retrySoon(j.Connection)
		}
	}
}

// retrySoon makes a failed upload run again in about ten minutes.
func (d *dirRunner) retrySoon(conn string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, j := range d.jobs {
		if j.Connection == conn {
			d.lastRun[conn] = time.Now().Add(-time.Duration(max(1, j.IntervalHours))*time.Hour + 10*time.Minute)
		}
	}
}

func (d *dirRunner) String() string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return fmt.Sprintf("relay=%v syncs=%d", d.relay.Load(), len(d.jobs))
}
