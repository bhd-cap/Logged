package collector

// Centrally controlled self-update.
//
// The headend names a target version in the heartbeat response. The collector
// downloads that build over its normal cloud client (ca_file and proxy apply),
// checks its ed25519 signature against the release keys compiled into this
// binary (internal/release), writes it to <binary>.new, keeps the running
// binary as <binary>.prev, swaps the two with an atomic rename and exits so
// systemd starts the new version.
//
// The new version is on trial until it completes a heartbeat. A marker file
// (<binary>.update-pending.json) records the trial; if the new binary cannot
// heartbeat within the trial period, or fails to start several times in a row,
// it puts <binary>.prev back and exits again, and the old version reports the
// rollback. A version that was rolled back is not tried again until the
// dashboard asks for a retry.
//
// In a container the image is the unit of release: the collector only reports
// that its image needs updating.

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/bhd-cap/logged/internal/release"
)

// ErrRestart is returned when the collector replaced (or restored) its binary
// and must be restarted by its supervisor to finish.
var ErrRestart = errors.New("restarting to finish a self-update")

// RestartExitCode is the exit status used for ErrRestart (systemd restarts the
// service on any exit with Restart=always).
const RestartExitCode = 75

const (
	maxTrialBoots     = 3
	defaultTrial      = 5 * time.Minute
	maxBinaryBytes    = 256 << 20
	updateMode        = "self"
	containerMode     = "container"
	disabledMode      = "disabled"
	stateDownloading  = "downloading"
	stateRestarting   = "restarting"
	stateUpdated      = "updated"
	stateRolledBack   = "rolled_back"
	stateFailed       = "failed"
	stateImageUpdate  = "image_update_needed"
	pendingFileSuffix = ".update-pending.json"
	stateFileSuffix   = ".update-state.json"
)

// UpdateConfig is the collector's local say over self-update.
type UpdateConfig struct {
	// Disabled turns self-update off on this collector whatever the headend asks.
	Disabled bool `yaml:"disabled"`
	// TrialPeriod is how long a new version has to complete a heartbeat before
	// it is rolled back (default 5m).
	TrialPeriod string `yaml:"trial_period"`
}

// updateOffer is the heartbeat response's "update" object.
type updateOffer struct {
	Version string `json:"version"`
	URL     string `json:"url"`
	SigURL  string `json:"sig_url"`
	Attempt int    `json:"attempt"`
}

// UpdateStatus is reported on every heartbeat as "update".
type UpdateStatus struct {
	Mode    string    `json:"mode"`             // self, container, disabled
	Reason  string    `json:"reason,omitempty"` // why disabled
	Key     string    `json:"key,omitempty"`    // trusted release key ids
	State   string    `json:"state,omitempty"`  // downloading, restarting, updated, rolled_back, failed, image_update_needed
	From    string    `json:"from,omitempty"`
	To      string    `json:"to,omitempty"`
	Error   string    `json:"error,omitempty"`
	Attempt int       `json:"attempt,omitempty"`
	At      time.Time `json:"at,omitzero"`
	// Blocked: the collector will not try To again until the dashboard asks
	// for a retry (after a rollback or a refused build).
	Blocked bool `json:"blocked,omitempty"`
}

// updateState persists across restarts (next to the binary).
type updateState struct {
	Last           UpdateStatus `json:"last"`
	BlockedVersion string       `json:"blocked_version,omitempty"`
	BlockedAttempt int          `json:"blocked_attempt,omitempty"`
}

// pendingUpdate marks a new binary on trial.
type pendingUpdate struct {
	From    string    `json:"from"`
	To      string    `json:"to"`
	Attempt int       `json:"attempt"`
	At      time.Time `json:"at"`
	Boots   int       `json:"boots"`
}

type updatePaths struct{ exe string }

func (p updatePaths) newBin() string  { return p.exe + ".new" }
func (p updatePaths) prev() string    { return p.exe + ".prev" }
func (p updatePaths) pending() string { return p.exe + pendingFileSuffix }
func (p updatePaths) state() string   { return p.exe + stateFileSuffix }

func (p updatePaths) readPending() *pendingUpdate {
	b, err := os.ReadFile(p.pending())
	if err != nil {
		return nil
	}
	var pu pendingUpdate
	if json.Unmarshal(b, &pu) != nil || pu.To == "" {
		return nil
	}
	return &pu
}

func (p updatePaths) readState() updateState {
	var st updateState
	if b, err := os.ReadFile(p.state()); err == nil {
		_ = json.Unmarshal(b, &st)
	}
	return st
}

func writeJSONFile(path string, v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(b); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	syncDir(filepath.Dir(path))
	return nil
}

func syncDir(dir string) {
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		d.Close()
	}
}

// rollback restores <binary>.prev and blocks the failed version.
func (p updatePaths) rollback(pu *pendingUpdate, reason string, now time.Time) error {
	st := p.readState()
	st.Last = UpdateStatus{State: stateRolledBack, From: pu.From, To: pu.To, Attempt: pu.Attempt, At: now, Error: reason}
	st.BlockedVersion, st.BlockedAttempt = pu.To, pu.Attempt
	if _, err := os.Stat(p.prev()); err != nil {
		st.Last.State, st.Last.Error = stateFailed, reason+"; no previous binary to roll back to"
		_ = writeJSONFile(p.state(), st)
		_ = os.Remove(p.pending())
		return nil // keep running what we have
	}
	if err := os.Rename(p.prev(), p.exe); err != nil {
		return fmt.Errorf("roll back to %s: %w", p.prev(), err)
	}
	syncDir(filepath.Dir(p.exe))
	_ = writeJSONFile(p.state(), st)
	_ = os.Remove(p.pending())
	slog.Error("self-update rolled back", "from", pu.To, "to", pu.From, "reason", reason)
	return ErrRestart
}

func executable() (string, error) {
	exe, err := os.Executable()
	if err != nil {
		return "", err
	}
	return filepath.EvalSymlinks(exe)
}

// BootCheck runs first thing at startup, before the configuration is read. If
// this binary is an update on trial it counts the start; after too many starts
// without a successful heartbeat it restores the previous binary and returns
// ErrRestart (the caller exits with RestartExitCode).
func BootCheck(version string) error {
	exe, err := executable()
	if err != nil {
		return nil
	}
	return bootCheck(updatePaths{exe}, version, time.Now())
}

func bootCheck(p updatePaths, version string, now time.Time) error {
	pu := p.readPending()
	if pu == nil {
		return nil
	}
	if pu.To != version {
		// Not the binary on trial: it was rolled back, or replaced by hand.
		st := p.readState()
		if version == pu.From {
			st.Last = UpdateStatus{State: stateRolledBack, From: pu.From, To: pu.To, Attempt: pu.Attempt, At: now,
				Error: "the previous version is running again"}
			st.BlockedVersion, st.BlockedAttempt = pu.To, pu.Attempt
			_ = writeJSONFile(p.state(), st)
		}
		_ = os.Remove(p.pending())
		return nil
	}
	pu.Boots++
	if pu.Boots > maxTrialBoots {
		return p.rollback(pu, fmt.Sprintf("version %s did not complete a heartbeat after %d starts", pu.To, maxTrialBoots), now)
	}
	_ = writeJSONFile(p.pending(), pu)
	return nil
}

// updater runs inside a collector.
type updater struct {
	paths   updatePaths
	version string
	arch    string
	keys    []ed25519.PublicKey
	mode    string
	reason  string
	trial   time.Duration
	client  *http.Client
	baseURL string
	token   string
	restart func()
	probe   func(ctx context.Context, path string) (string, error)
	now     func() time.Time

	mu        sync.Mutex
	st        updateState
	pending   *pendingUpdate
	busy      bool
	nextTry   time.Time
	backoff   time.Duration
	trialDone chan struct{}
}

func probeVersion(ctx context.Context, path string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, path, "-version").Output()
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(out)), nil
}

func inContainer() bool {
	if os.Getenv("LOGGED_RUNTIME") == "container" {
		return true
	}
	for _, f := range []string{"/.dockerenv", "/run/.containerenv"} {
		if _, err := os.Stat(f); err == nil {
			return true
		}
	}
	return false
}

func dirWritable(dir string) bool {
	f, err := os.CreateTemp(dir, ".logged-collector-wtest-*")
	if err != nil {
		return false
	}
	name := f.Name()
	f.Close()
	_ = os.Remove(name)
	return true
}

// newUpdater works out whether self-update can run here.
func newUpdater(cfg *Config, client *http.Client, version string, keys []ed25519.PublicKey, restart func()) *updater {
	u := &updater{version: version, arch: runtime.GOARCH, keys: keys, client: client, baseURL: strings.TrimRight(cfg.Cloud.URL, "/"),
		token: cfg.Cloud.Token, restart: restart, probe: probeVersion, now: time.Now, trial: defaultTrial, trialDone: make(chan struct{})}
	if d, err := time.ParseDuration(cfg.Update.TrialPeriod); err == nil && d >= 10*time.Second {
		u.trial = d
	}
	var ids []string
	for _, k := range keys {
		ids = append(ids, release.KeyID(k))
	}
	u.mode = updateMode
	exe, err := executable()
	switch sup := os.Getenv("LOGGED_SELF_UPDATE"); {
	case inContainer():
		u.mode = containerMode
	case len(keys) == 0:
		u.mode, u.reason = disabledMode, "this build has no release key compiled in"
	case cfg.Update.Disabled || sup == "off":
		u.mode, u.reason = disabledMode, "turned off in the collector's local configuration"
	case os.Getenv("INVOCATION_ID") == "" && sup != "on":
		u.mode, u.reason = disabledMode, "not running under systemd (set LOGGED_SELF_UPDATE=on if a supervisor restarts it)"
	case err != nil:
		u.mode, u.reason = disabledMode, "cannot locate the running binary: "+err.Error()
	case !dirWritable(filepath.Dir(exe)):
		u.mode, u.reason = disabledMode, "cannot write "+filepath.Dir(exe)+" (reinstall with the current install-collector.sh)"
	}
	if exe != "" {
		u.paths = updatePaths{exe}
		u.st = u.paths.readState()
		if pu := u.paths.readPending(); pu != nil && pu.To == version {
			u.pending = pu
		}
	}
	if len(ids) > 0 {
		u.st.Last.Key = strings.Join(ids, ",")
	}
	return u
}

// status is what the heartbeat reports.
func (u *updater) status() UpdateStatus {
	u.mu.Lock()
	defer u.mu.Unlock()
	s := u.st.Last
	if u.pending != nil {
		// The server only sees this if the heartbeat carrying it succeeds,
		// which is exactly what ends the trial.
		s = UpdateStatus{State: stateUpdated, From: u.pending.From, To: u.pending.To, Attempt: u.pending.Attempt, At: u.now().UTC()}
	}
	s.Mode, s.Reason = u.mode, u.reason
	s.Key = u.st.Last.Key
	s.Blocked = u.pending == nil && s.To != "" && s.To == u.st.BlockedVersion && s.Attempt <= u.st.BlockedAttempt
	return s
}

func (u *updater) setLast(s UpdateStatus) {
	key := u.st.Last.Key
	s.Key = key
	if s.At.IsZero() {
		s.At = u.now().UTC()
	}
	u.st.Last = s
	if u.paths.exe != "" && u.mode == updateMode {
		_ = writeJSONFile(u.paths.state(), u.st)
	}
}

// heartbeatOK ends a trial: the new version reached the headend.
func (u *updater) heartbeatOK() {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.pending == nil {
		return
	}
	pu := u.pending
	u.pending = nil
	_ = os.Remove(u.paths.pending())
	u.setLast(UpdateStatus{State: stateUpdated, From: pu.From, To: pu.To, Attempt: pu.Attempt})
	slog.Info("self-update complete", "from", pu.From, "to", pu.To)
	close(u.trialDone)
}

// watchTrial rolls back if the new version does not heartbeat in time.
func (u *updater) watchTrial(ctx context.Context) {
	u.mu.Lock()
	pu := u.pending
	u.mu.Unlock()
	if pu == nil {
		return
	}
	slog.Info("new version on trial until its first heartbeat", "version", pu.To, "trial", u.trial.String())
	t := time.NewTimer(u.trial)
	defer t.Stop()
	select {
	case <-ctx.Done():
	case <-u.trialDone:
	case <-t.C:
		u.mu.Lock()
		if u.pending == nil {
			u.mu.Unlock()
			return
		}
		err := u.paths.rollback(u.pending, fmt.Sprintf("version %s did not complete a heartbeat within %s", pu.To, u.trial), u.now().UTC())
		u.pending = nil
		u.st = u.paths.readState()
		u.mu.Unlock()
		if errors.Is(err, ErrRestart) {
			u.restart()
		} else if err != nil {
			slog.Error("self-update rollback failed", "err", err)
		}
	}
}

// offer handles the heartbeat response's update offer (nil = none).
func (u *updater) offer(ctx context.Context, off *updateOffer) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if off == nil || off.Version == "" || off.Version == u.version {
		if u.st.Last.State == stateImageUpdate {
			u.st.Last = UpdateStatus{Key: u.st.Last.Key}
		}
		return
	}
	switch {
	case u.mode == containerMode:
		u.st.Last = UpdateStatus{State: stateImageUpdate, From: u.version, To: off.Version, Attempt: off.Attempt, At: u.now().UTC(), Key: u.st.Last.Key,
			Error: "update the collector image to " + off.Version}
		return
	case u.mode != updateMode, u.pending != nil, u.busy:
		return
	case off.Version == u.st.BlockedVersion && off.Attempt <= u.st.BlockedAttempt:
		return // rolled back or refused before; waits for a retry from the dashboard
	case u.now().Before(u.nextTry):
		return
	}
	u.busy = true
	go u.install(ctx, *off)
}

func (u *updater) install(ctx context.Context, off updateOffer) {
	u.mu.Lock()
	u.setLast(UpdateStatus{State: stateDownloading, From: u.version, To: off.Version, Attempt: off.Attempt})
	u.mu.Unlock()
	permanent, err := u.fetchAndSwap(ctx, off)
	u.mu.Lock()
	defer u.mu.Unlock()
	u.busy = false
	if err != nil {
		_ = os.Remove(u.paths.newBin())
		if ctx.Err() != nil {
			return
		}
		u.setLast(UpdateStatus{State: stateFailed, From: u.version, To: off.Version, Attempt: off.Attempt, Error: err.Error()})
		if permanent {
			u.st.BlockedVersion, u.st.BlockedAttempt = off.Version, off.Attempt
			u.setLast(u.st.Last)
			slog.Error("self-update refused", "version", off.Version, "err", err)
			return
		}
		u.backoff = min(max(u.backoff*2, time.Minute), time.Hour)
		u.nextTry = u.now().Add(u.backoff)
		slog.Warn("self-update download failed; will retry", "version", off.Version, "err", err, "retry_in", u.backoff)
		return
	}
	u.backoff = 0
	u.setLast(UpdateStatus{State: stateRestarting, From: u.version, To: off.Version, Attempt: off.Attempt})
	slog.Info("self-update installed; restarting", "from", u.version, "to", off.Version)
	u.restart()
}

// cloudPath accepts only paths on the cloud (the bearer token goes along).
func cloudPath(p string) (string, error) {
	if !strings.HasPrefix(p, "/") || strings.HasPrefix(p, "//") || strings.ContainsAny(p, "\\@") {
		return "", fmt.Errorf("refusing download path %q", p)
	}
	return p, nil
}

func (u *updater) get(ctx context.Context, path string) (*http.Response, error) {
	p, err := cloudPath(path)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.baseURL+p, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+u.token)
	req.Header.Set("User-Agent", "logged-collector/"+u.version)
	resp, err := u.client.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		resp.Body.Close()
		return nil, fmt.Errorf("GET %s: HTTP %d", p, resp.StatusCode)
	}
	return resp, nil
}

// fetchAndSwap downloads, verifies and installs off. permanent means retrying
// the same offer cannot help (bad signature, wrong build).
func (u *updater) fetchAndSwap(ctx context.Context, off updateOffer) (permanent bool, err error) {
	if !release.ValidVersion(off.Version) {
		return true, fmt.Errorf("invalid version %q", off.Version)
	}
	resp, err := u.get(ctx, off.SigURL)
	if err != nil {
		return false, err
	}
	sig, err := io.ReadAll(io.LimitReader(resp.Body, 8192))
	resp.Body.Close()
	if err != nil {
		return false, err
	}
	// Refuse early if the signature is no good before fetching ~20 MB.
	if _, err := release.Verify(u.keys, sig); err != nil {
		return true, fmt.Errorf("signature rejected: %w", err)
	}

	resp, err = u.get(ctx, off.URL)
	if err != nil {
		return false, err
	}
	defer resp.Body.Close()
	f, err := os.OpenFile(u.paths.newBin(), os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o700)
	if err != nil {
		return false, err
	}
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(f, h), io.LimitReader(resp.Body, maxBinaryBytes+1))
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return false, fmt.Errorf("download: %w", err)
	}
	if n > maxBinaryBytes {
		return true, errors.New("download larger than 256 MB")
	}
	if err := release.Check(u.keys, sig, off.Version, u.arch, hex.EncodeToString(h.Sum(nil))); err != nil {
		return true, fmt.Errorf("signature rejected: %w", err)
	}
	if err := os.Chmod(u.paths.newBin(), 0o755); err != nil {
		return false, err
	}
	got, err := u.probe(ctx, u.paths.newBin())
	if err != nil {
		return true, fmt.Errorf("new binary does not run: %w", err)
	}
	if got != "logged-collector "+off.Version {
		return true, fmt.Errorf("new binary reports %q, expected version %s", got, off.Version)
	}

	// Keep the running binary as .prev (a hard link, so the swap below never
	// leaves the path empty), mark the trial, then swap atomically.
	_ = os.Remove(u.paths.prev())
	if err := os.Link(u.paths.exe, u.paths.prev()); err != nil {
		if err := copyFile(u.paths.exe, u.paths.prev()); err != nil {
			return false, fmt.Errorf("keep previous binary: %w", err)
		}
	}
	pu := pendingUpdate{From: u.version, To: off.Version, Attempt: off.Attempt, At: u.now().UTC()}
	if err := writeJSONFile(u.paths.pending(), pu); err != nil {
		return false, fmt.Errorf("write trial marker: %w", err)
	}
	if err := os.Rename(u.paths.newBin(), u.paths.exe); err != nil {
		_ = os.Remove(u.paths.pending())
		return false, fmt.Errorf("swap: %w", err)
	}
	syncDir(filepath.Dir(u.paths.exe))
	return false, nil
}

func copyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o755)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return err
	}
	if err := out.Sync(); err != nil {
		out.Close()
		return err
	}
	return out.Close()
}
