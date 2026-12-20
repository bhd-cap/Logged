package collector

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bhd-cap/logged/internal/release"
)

type releaseServer struct {
	srv  *httptest.Server
	bin  []byte
	sig  []byte
	hits atomic.Int32
}

func newReleaseServer(t *testing.T, bin, sig []byte) *releaseServer {
	rs := &releaseServer{bin: bin, sig: sig}
	rs.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+testToken {
			w.WriteHeader(401)
			return
		}
		switch r.URL.Path {
		case "/downloads/releases/B/logged-collector-linux-" + runtime.GOARCH:
			rs.hits.Add(1)
			w.Write(rs.bin)
		case "/downloads/releases/B/logged-collector-linux-" + runtime.GOARCH + ".sig":
			w.Write(rs.sig)
		default:
			w.WriteHeader(404)
		}
	}))
	t.Cleanup(rs.srv.Close)
	return rs
}

func genKey(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return priv
}

// testUpdater runs version "A" from a fake binary in a temp dir.
func testUpdater(t *testing.T, base string, keys []ed25519.PublicKey) (*updater, *atomic.Int32) {
	t.Helper()
	dir := t.TempDir()
	exe := filepath.Join(dir, "logged-collector")
	if err := os.WriteFile(exe, []byte("binary A"), 0o755); err != nil {
		t.Fatal(err)
	}
	var restarts atomic.Int32
	u := &updater{paths: updatePaths{exe}, version: "A", arch: runtime.GOARCH, keys: keys, mode: updateMode, trial: time.Minute,
		client: http.DefaultClient, baseURL: base, token: testToken, now: time.Now, trialDone: make(chan struct{}),
		restart: func() { restarts.Add(1) },
		probe: func(_ context.Context, p string) (string, error) {
			b, err := os.ReadFile(p)
			if string(b) == "binary B" {
				return "logged-collector B", err
			}
			return "logged-collector ?", err
		}}
	return u, &restarts
}

func offerB(attempt int) *updateOffer {
	p := "/downloads/releases/B/logged-collector-linux-" + runtime.GOARCH
	return &updateOffer{Version: "B", URL: p, SigURL: p + ".sig", Attempt: attempt}
}

func waitIdle(t *testing.T, u *updater) {
	t.Helper()
	for i := 0; i < 200; i++ {
		u.mu.Lock()
		busy := u.busy
		u.mu.Unlock()
		if !busy {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("update did not finish")
}

func fileIs(t *testing.T, path, want string) {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil || string(b) != want {
		t.Fatalf("%s = %q (%v), want %q", filepath.Base(path), b, err, want)
	}
}

func TestUpdateRefusesBadSignatures(t *testing.T) {
	trusted, rogue := genKey(t), genKey(t)
	keys := []ed25519.PublicKey{trusted.Public().(ed25519.PublicKey)}
	bin := []byte("binary B")
	good, _ := release.Sign(trusted, "B", runtime.GOARCH, bin)
	cases := map[string]struct {
		bin, sig []byte
		keys     []ed25519.PublicKey
	}{
		"signed by an untrusted key":         {bin, must(release.Sign(rogue, "B", runtime.GOARCH, bin)), keys},
		"binary swapped after signing":       {[]byte("binary B, but evil"), good, keys},
		"signature for another version":      {bin, must(release.Sign(trusted, "C", runtime.GOARCH, bin)), keys},
		"signature for another arch":         {bin, must(release.Sign(trusted, "B", otherArch(), bin)), keys},
		"sha256 file instead of a signature": {bin, []byte("0123  logged-collector\n"), keys},
		"no release key compiled in":         {bin, good, nil},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			rs := newReleaseServer(t, tc.bin, tc.sig)
			u, restarts := testUpdater(t, rs.srv.URL, tc.keys)
			u.offer(context.Background(), offerB(1))
			waitIdle(t, u)
			fileIs(t, u.paths.exe, "binary A")
			if _, err := os.Stat(u.paths.newBin()); !os.IsNotExist(err) {
				t.Error(".new left behind")
			}
			if _, err := os.Stat(u.paths.pending()); !os.IsNotExist(err) {
				t.Error("trial marker written")
			}
			st := u.status()
			if st.State != stateFailed || st.Error == "" || !st.Blocked || restarts.Load() != 0 {
				t.Fatalf("status %+v restarts %d", st, restarts.Load())
			}
			// refused versions are not fetched again until the dashboard asks for a retry
			hits := rs.hits.Load()
			u.offer(context.Background(), offerB(1))
			waitIdle(t, u)
			if rs.hits.Load() != hits || u.st.BlockedVersion != "B" {
				t.Errorf("refused version retried (blocked %q)", u.st.BlockedVersion)
			}
		})
	}
}

func must(b []byte, err error) []byte {
	if err != nil {
		panic(err)
	}
	return b
}

func otherArch() string {
	if runtime.GOARCH == "arm64" {
		return "amd64"
	}
	return "arm64"
}

func TestUpdateSwapTrialAndCommit(t *testing.T) {
	key := genKey(t)
	bin := []byte("binary B")
	rs := newReleaseServer(t, bin, must(release.Sign(key, "B", runtime.GOARCH, bin)))
	u, restarts := testUpdater(t, rs.srv.URL, []ed25519.PublicKey{key.Public().(ed25519.PublicKey)})
	u.offer(context.Background(), offerB(1))
	waitIdle(t, u)
	if restarts.Load() != 1 {
		t.Fatalf("restart not requested: %+v", u.status())
	}
	fileIs(t, u.paths.exe, "binary B")
	fileIs(t, u.paths.prev(), "binary A")
	if fi, _ := os.Stat(u.paths.exe); fi.Mode().Perm() != 0o755 {
		t.Errorf("mode %v", fi.Mode())
	}
	pu := u.paths.readPending()
	if pu == nil || pu.From != "A" || pu.To != "B" {
		t.Fatalf("pending %+v", pu)
	}
	if st := u.status(); st.State != stateRestarting {
		t.Errorf("state %q", st.State)
	}

	// The new binary starts: one boot counted, trial running, first heartbeat commits.
	if err := bootCheck(u.paths, "B", time.Now()); err != nil {
		t.Fatal(err)
	}
	b, _ := testUpdater(t, rs.srv.URL, u.keys)
	b.paths, b.version = u.paths, "B"
	b.st = b.paths.readState()
	b.pending = b.paths.readPending()
	if b.pending == nil || b.pending.Boots != 1 {
		t.Fatalf("trial %+v", b.pending)
	}
	if st := b.status(); st.State != stateUpdated || st.To != "B" {
		t.Errorf("trial heartbeat reports %+v", st)
	}
	b.heartbeatOK()
	if _, err := os.Stat(b.paths.pending()); !os.IsNotExist(err) {
		t.Error("trial marker not cleared")
	}
	if st := b.paths.readState(); st.Last.State != stateUpdated || st.Last.From != "A" || st.Last.To != "B" {
		t.Errorf("state %+v", st.Last)
	}
	// Offering the running version again does nothing.
	b.offer(context.Background(), offerB(1))
	if b.busy {
		t.Error("re-installing the running version")
	}
}

func TestUpdateRollsBackWithoutHeartbeat(t *testing.T) {
	u, _ := testUpdater(t, "http://127.0.0.1:1", nil)
	// state after a swap to B: exe = B, prev = A, marker present
	os.WriteFile(u.paths.prev(), []byte("binary A"), 0o755)
	os.WriteFile(u.paths.exe, []byte("binary B"), 0o755)
	writeJSONFile(u.paths.pending(), pendingUpdate{From: "A", To: "B", Attempt: 2, At: time.Now()})

	b, restarts := testUpdater(t, "http://127.0.0.1:1", nil)
	b.paths, b.version, b.trial = u.paths, "B", 50*time.Millisecond
	b.pending = b.paths.readPending()
	done := make(chan struct{})
	go func() { b.watchTrial(context.Background()); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("trial never expired")
	}
	if restarts.Load() != 1 {
		t.Fatal("no restart after rollback")
	}
	fileIs(t, u.paths.exe, "binary A")
	if _, err := os.Stat(u.paths.prev()); !os.IsNotExist(err) {
		t.Error(".prev still there (it is the running binary now)")
	}
	if _, err := os.Stat(u.paths.pending()); !os.IsNotExist(err) {
		t.Error("trial marker left")
	}
	st := u.paths.readState()
	if st.Last.State != stateRolledBack || st.BlockedVersion != "B" || st.BlockedAttempt != 2 {
		t.Fatalf("state %+v", st)
	}

	// Version A starts again: it reports the rollback and does not retry B
	// until the dashboard bumps the attempt.
	if err := bootCheck(u.paths, "A", time.Now()); err != nil {
		t.Fatal(err)
	}
	a, _ := testUpdater(t, "http://127.0.0.1:1", nil)
	a.paths = u.paths
	a.st = a.paths.readState()
	if s := a.status(); s.State != stateRolledBack || s.From != "A" || s.To != "B" || !s.Blocked {
		t.Errorf("A reports %+v", s)
	}
	a.offer(context.Background(), offerB(2))
	if a.busy {
		t.Error("retried a rolled-back version")
	}
	a.offer(context.Background(), offerB(3))
	if !a.busy {
		t.Error("dashboard retry ignored")
	}
	waitIdle(t, a)
	// the cloud is unreachable here: a transient failure is retried with backoff, not blocked
	if s := a.status(); s.State != stateFailed || s.Blocked || a.nextTry.IsZero() {
		t.Errorf("transient failure: %+v", s)
	}
}

func TestBootCheckRollsBackCrashLoop(t *testing.T) {
	u, _ := testUpdater(t, "", nil)
	os.WriteFile(u.paths.prev(), []byte("binary A"), 0o755)
	os.WriteFile(u.paths.exe, []byte("binary B"), 0o755)
	writeJSONFile(u.paths.pending(), pendingUpdate{From: "A", To: "B", Attempt: 1})
	for i := 1; i <= maxTrialBoots; i++ {
		if err := bootCheck(u.paths, "B", time.Now()); err != nil {
			t.Fatalf("boot %d: %v", i, err)
		}
	}
	if err := bootCheck(u.paths, "B", time.Now()); err != ErrRestart {
		t.Fatalf("crash loop not rolled back: %v", err)
	}
	fileIs(t, u.paths.exe, "binary A")
	if st := u.paths.readState(); st.Last.State != stateRolledBack {
		t.Errorf("state %+v", st.Last)
	}
}

func TestContainerReportsImageUpdate(t *testing.T) {
	u, _ := testUpdater(t, "", nil)
	u.mode = containerMode
	u.offer(context.Background(), offerB(1))
	if st := u.status(); st.State != stateImageUpdate || st.To != "B" || u.busy {
		t.Fatalf("%+v", st)
	}
	u.offer(context.Background(), nil)
	if st := u.status(); st.State != "" {
		t.Errorf("image notice not cleared: %+v", st)
	}
}
