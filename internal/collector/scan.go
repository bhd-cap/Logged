package collector

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/bhd-cap/logged/internal/scanner"
)

// scanRunner schedules network scans on this collector. Settings come from the
// cloud (Data sources → Collectors → Scanning) or, for offline sites, from the
// local config file; the central version wins once one has been received.
type scanRunner struct {
	c *Collector

	mu       sync.Mutex
	settings *scanner.Settings
	version  int
	st       scanner.Status
	request  string // latest scan-now id from the cloud
	cancel   context.CancelFunc
	wake     chan struct{}

	// overridable in tests
	maxRuntime time.Duration
	tick       time.Duration
}

type scanState struct {
	Version  int               `json:"version"`
	Settings *scanner.Settings `json:"settings"`
	Status   scanner.Status    `json:"status"`
}

func newScanRunner(c *Collector) *scanRunner {
	r := &scanRunner{c: c, wake: make(chan struct{}, 1), maxRuntime: 12 * time.Hour, tick: 30 * time.Second}
	if c.cfg.Scanner != nil {
		s := *c.cfg.Scanner
		r.settings = &s
	}
	if b, err := os.ReadFile(r.statePath()); err == nil {
		var st scanState
		if json.Unmarshal(b, &st) == nil {
			r.st = st.Status
			r.st.Running, r.st.Progress = false, nil
			if st.Version > 0 {
				r.version, r.settings = st.Version, st.Settings
			}
		}
	}
	return r
}

func (r *scanRunner) statePath() string { return filepath.Join(r.c.cfg.Spool.Dir, "scan-state.json") }
func (r *scanRunner) pendingPath() string {
	return filepath.Join(r.c.cfg.Spool.Dir, "scan-pending.json.gz")
}

func (r *scanRunner) persistLocked() {
	b, _ := json.Marshal(scanState{Version: r.version, Settings: r.settings, Status: r.st})
	_ = os.WriteFile(r.statePath(), b, 0o600)
}

// status is included in heartbeats.
func (r *scanRunner) status() scanner.Status {
	r.mu.Lock()
	defer r.mu.Unlock()
	st := r.st
	st.Version = r.version
	st.Enabled = r.settings != nil && r.settings.Enabled
	if st.Enabled && !st.Running {
		st.NextRun = r.settings.Normalized().NextRun(st.LastStarted, time.Now())
	}
	_, err := os.Stat(r.pendingPath())
	st.PendingUpload = err == nil
	if st.Progress != nil {
		p := *st.Progress
		st.Progress = &p
	}
	return st
}

// apply takes settings from a heartbeat response. A nil settings with a new
// version turns scanning off.
func (r *scanRunner) apply(version int, raw json.RawMessage, request string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if version != r.version {
		var s *scanner.Settings
		if len(raw) > 0 && string(raw) != "null" {
			s = &scanner.Settings{}
			if err := json.Unmarshal(raw, s); err != nil {
				r.st.LastError = "scan settings rejected: " + err.Error()
				return
			}
			if err := s.Validate(); err != nil {
				r.st.LastError = "scan settings rejected: " + err.Error()
				slog.Error("scan settings rejected", "err", err)
				return
			}
		}
		r.version, r.settings = version, s
		if (s == nil || !s.Enabled) && r.cancel != nil {
			r.cancel() // scanning was switched off mid-scan
		}
		r.persistLocked()
		slog.Info("scan settings applied", "version", version, "enabled", s != nil && s.Enabled)
	}
	if request != "" && request != r.st.HandledRequest && request != r.request {
		r.request = request
		select {
		case r.wake <- struct{}{}:
		default:
		}
	}
}

func (r *scanRunner) loop(ctx context.Context) {
	t := time.NewTicker(r.tick)
	defer t.Stop()
	for {
		r.uploadPending(ctx)
		r.maybeStart(ctx)
		select {
		case <-ctx.Done():
			r.mu.Lock()
			if r.cancel != nil {
				r.cancel()
			}
			r.mu.Unlock()
			return
		case <-t.C:
		case <-r.wake:
		}
	}
}

func (r *scanRunner) maybeStart(ctx context.Context) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.st.Running {
		return
	}
	requested := r.request != "" && r.request != r.st.HandledRequest
	if r.settings == nil || !r.settings.Enabled {
		if requested {
			r.st.HandledRequest, r.st.LastError = r.request, "scan requested but scanning is not enabled on this collector"
			r.persistLocked()
		}
		return
	}
	s := r.settings.Normalized()
	now := time.Now()
	due := (r.st.LastStarted.IsZero() || now.Sub(r.st.LastStarted) >= s.IntervalDuration()) && s.InWindow(now)
	if !due && !requested {
		return
	}
	reason := "scheduled"
	if requested {
		reason = r.request
		r.st.HandledRequest = r.request
	}
	sc, err := scanner.New(s)
	if err != nil {
		r.st.LastError = err.Error()
		r.persistLocked()
		return
	}
	rctx, cancel := context.WithTimeout(ctx, r.maxRuntime)
	r.cancel = cancel
	r.st.Running, r.st.LastStarted, r.st.LastError = true, now.UTC(), ""
	r.st.Progress = &scanner.Progress{Phase: "starting"}
	r.persistLocked()
	sc.OnProgress = func(p scanner.Progress) {
		r.mu.Lock()
		r.st.Progress = &p
		r.mu.Unlock()
	}
	slog.Info("network scan started", "reason", reason, "targets", strings.Join(s.Targets, ","))
	go func() {
		defer cancel()
		res, err := sc.Run(rctx)
		r.mu.Lock()
		r.cancel = nil
		r.st.Running, r.st.Progress = false, nil
		r.st.LastFinished = time.Now().UTC()
		if err != nil {
			r.st.LastError = err.Error()
			r.persistLocked()
			r.mu.Unlock()
			return
		}
		res.Requested = reason
		findings := 0
		for _, h := range res.Hosts {
			findings += len(h.Findings)
		}
		r.st.LastScanID, r.st.LastHostsUp, r.st.LastFindings, r.st.LastError = res.ScanID, res.HostsUp, findings, res.Error
		r.persistLocked()
		r.mu.Unlock()
		slog.Info("network scan finished", "scan_id", res.ScanID, "hosts_up", res.HostsUp, "findings", findings, "partial", res.Partial)
		body, err := gzipJSON(res)
		if err != nil {
			return
		}
		if err := r.upload(ctx, body); err != nil {
			// keep the newest unsent result; it is retried every tick
			_ = os.WriteFile(r.pendingPath(), body, 0o600)
			slog.Warn("scan result upload failed; will retry", "err", err)
		}
	}()
}

func (r *scanRunner) uploadPending(ctx context.Context) {
	b, err := os.ReadFile(r.pendingPath())
	if err != nil {
		return
	}
	if err := r.upload(ctx, b); err == nil || errors.Is(err, errPermanent) {
		_ = os.Remove(r.pendingPath())
	}
}

func (r *scanRunner) upload(ctx context.Context, body []byte) error {
	c := r.c
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(c.cfg.Cloud.URL, "/")+"/api/v1/collectors/scan-results", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.cfg.Cloud.Token)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Content-Encoding", "gzip")
	req.Header.Set("User-Agent", "logged-collector/"+Version)
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	msg, _ := io.ReadAll(io.LimitReader(resp.Body, 2048))
	resp.Body.Close()
	switch {
	case resp.StatusCode == 200 || resp.StatusCode == 202:
		return nil
	case resp.StatusCode == 400 || resp.StatusCode == 413:
		r.mu.Lock()
		r.st.LastError = fmt.Sprintf("cloud rejected scan result: HTTP %d %s", resp.StatusCode, strings.TrimSpace(string(msg)))
		r.mu.Unlock()
		return errPermanent
	}
	return fmt.Errorf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(msg)))
}

func gzipJSON(v any) ([]byte, error) {
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	if err := json.NewEncoder(zw).Encode(v); err != nil {
		return nil, err
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}
