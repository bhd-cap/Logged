package server

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"io"
	"mime/multipart"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/bhd-cap/logged/internal/meta"
	"github.com/bhd-cap/logged/internal/release"
)

func TestResolveTargetPrecedence(t *testing.T) {
	p := updatePolicy{Rings: []updateRing{{Name: "lab", Version: "C"}, {Name: "pilot", Version: "B"}, {Name: "frozen"}, {Name: "all", Version: "A"}}}
	cases := []struct {
		name               string
		tRing, tVer        string
		cRing, cVer        string
		want, ring, source string
	}{
		{"default ring", "", "", "", "", "A", "all", "default_ring"},
		{"client ring", "pilot", "", "", "", "B", "pilot", "client_ring"},
		{"client pin beats client ring", "pilot", "Z", "", "", "Z", "", "client"},
		{"collector ring beats client settings", "pilot", "Z", "lab", "", "C", "lab", "collector_ring"},
		{"collector pin beats everything", "pilot", "Z", "lab", "Y", "Y", "", "collector"},
		{"empty ring holds", "pilot", "", "frozen", "", "", "frozen", "collector_ring"},
		{"deleted ring falls through", "gone", "", "gone", "", "A", "all", "default_ring"},
	}
	for _, tc := range cases {
		got := resolveTarget(p, &meta.Tenant{UpdateRing: tc.tRing, UpdateVersion: tc.tVer}, &meta.Collector{UpdateRing: tc.cRing, UpdateVersion: tc.cVer})
		if got.Version != tc.want || got.Ring != tc.ring || got.Source != tc.source {
			t.Errorf("%s: got %+v, want %s/%s/%s", tc.name, got, tc.want, tc.ring, tc.source)
		}
	}
	if got := resolveTarget(defaultUpdatePolicy(), nil, &meta.Collector{}); got.Version != "" || got.Ring != "all" {
		t.Errorf("fresh install pushes %+v", got)
	}
}

// withReleaseKey compiles a test key into the server for the test's duration.
func withReleaseKey(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	old := release.PublicKeys
	release.PublicKeys = release.EncodePublicKey(priv.Public().(ed25519.PublicKey))
	t.Cleanup(func() { release.PublicKeys = old })
	return priv
}

func writeRelease(t *testing.T, dir string, priv ed25519.PrivateKey, version, arch string) {
	t.Helper()
	d := filepath.Join(dir, version)
	os.MkdirAll(d, 0o755)
	bin := []byte("collector " + version + " " + arch)
	sig, err := release.Sign(priv, version, arch, bin)
	if err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(d, release.BinaryName(arch)), bin, 0o644)
	os.WriteFile(filepath.Join(d, release.BinaryName(arch)+".sig"), sig, 0o644)
}

func TestCollectorUpdateRollout(t *testing.T) {
	priv := withReleaseKey(t)
	e := setup(t)
	e.s.Cfg.ReleasesDir = t.TempDir()
	writeRelease(t, e.s.Cfg.ReleasesDir, priv, "1.1.0", "amd64")
	writeRelease(t, e.s.Cfg.ReleasesDir, priv, "1.2.0", "amd64")
	writeRelease(t, e.s.Cfg.ReleasesDir, priv, "1.2.0", "arm64")
	_, rogue, _ := ed25519.GenerateKey(rand.Reader)
	writeRelease(t, e.s.Cfg.ReleasesDir, rogue, "1.3.0", "amd64") // dropped in by hand, wrong key
	ctx := context.Background()
	tokA, colA, _ := e.m.CreateCollector(ctx, "acme", "acme-hq", "")
	tokG, colG, _ := e.m.CreateCollector(ctx, "globex", "globex-hq", "")
	admin := e.login("admin@bh.test")
	tadmin := e.login("tadmin@acme.test")
	beat := func(tok, version string, upd map[string]any) map[string]any {
		_, hb := collectorDo(t, e, tok, "POST", "/api/v1/collectors/heartbeat", map[string]any{"version": version, "arch": "amd64", "os": "linux", "update": upd})
		return hb
	}

	// nothing targeted yet
	if hb := beat(tokA, "1.0.0", map[string]any{"mode": "self"}); hb["update"] != nil {
		t.Fatalf("offered without a target: %v", hb["update"])
	}

	// clients cannot steer versions
	if code, _ := tadmin.do("PUT", "/api/v1/collector-updates", map[string]any{"rings": []any{map[string]string{"name": "all", "version": "1.2.0"}}}); code != 403 {
		t.Errorf("tenant admin set rings: %d", code)
	}
	if code, _ := tadmin.do("PATCH", "/api/v1/tenants/acme/collectors/"+colA.ID, map[string]any{"update_version": "1.2.0"}); code != 403 {
		t.Errorf("tenant admin pinned a version: %d", code)
	}
	if code, _ := tadmin.do("GET", "/api/v1/collector-updates", nil); code != 403 {
		t.Errorf("tenant admin read rollout: %d", code)
	}
	// unknown versions and missing "all" ring are refused
	for name, body := range map[string]any{
		"unknown version":  map[string]any{"rings": []any{map[string]string{"name": "all", "version": "9.9.9"}}},
		"unverified build": map[string]any{"rings": []any{map[string]string{"name": "all", "version": "1.3.0"}}},
		"no all ring":      map[string]any{"rings": []any{map[string]string{"name": "lab", "version": "1.2.0"}}},
		"bad name":         map[string]any{"rings": []any{map[string]string{"name": "all"}, map[string]string{"name": "Lab Ring"}}},
	} {
		if code, d := admin.do("PUT", "/api/v1/collector-updates", body); code != 400 {
			t.Errorf("%s: %d %v", name, code, d)
		}
	}

	// lab gets 1.2.0, everyone else 1.1.0; acme is in the lab ring
	code, d := admin.do("PUT", "/api/v1/collector-updates", map[string]any{"rings": []any{
		map[string]string{"name": "lab", "version": "1.2.0"}, map[string]string{"name": "pilot"}, map[string]string{"name": "all", "version": "1.1.0"}}})
	if code != 200 {
		t.Fatalf("set rings: %d %v", code, d)
	}
	if code, d := admin.do("PUT", "/api/v1/tenants/acme/collector-update", map[string]any{"update_ring": "lab"}); code != 200 {
		t.Fatalf("assign ring: %d %v", code, d)
	}
	hb := beat(tokA, "1.0.0", map[string]any{"mode": "self"})
	off, _ := hb["update"].(map[string]any)
	if off == nil || off["version"] != "1.2.0" || off["url"] != "/downloads/releases/1.2.0/logged-collector-linux-amd64" || off["sig_url"] != off["url"].(string)+".sig" {
		t.Fatalf("lab offer: %v", hb["update"])
	}
	if off := beat(tokG, "1.0.0", nil)["update"].(map[string]any); off["version"] != "1.1.0" {
		t.Errorf("globex offer: %v", off)
	}
	// up to date: no offer
	if hb := beat(tokA, "1.2.0", nil); hb["update"] != nil {
		t.Errorf("offered the running version: %v", hb["update"])
	}
	// a pin on the collector overrides its client's ring; no build for the arch = no offer
	if code, d := admin.do("PATCH", "/api/v1/tenants/globex/collectors/"+colG.ID, map[string]any{"update_version": "1.2.0"}); code != 200 {
		t.Fatalf("pin: %d %v", code, d)
	}
	if off := beat(tokG, "1.1.0", nil)["update"].(map[string]any); off["version"] != "1.2.0" {
		t.Errorf("pinned offer: %v", off)
	}
	_, hb = collectorDo(t, e, tokG, "POST", "/api/v1/collectors/heartbeat", map[string]any{"version": "1.1.0", "arch": "arm"})
	if hb["update"] != nil {
		t.Errorf("offered a build that does not exist for arm: %v", hb["update"])
	}

	// the release files are served, and nothing else
	for path, want := range map[string]int{
		"/downloads/releases/1.2.0/logged-collector-linux-amd64":     200,
		"/downloads/releases/1.2.0/logged-collector-linux-amd64.sig": 200,
		"/downloads/releases/1.1.0/logged-collector-linux-arm64":     404,
		"/downloads/releases/9.9.9/logged-collector-linux-amd64":     404,
		"/downloads/releases/1.2.0/..%2f..%2fetc%2fpasswd":           404,
	} {
		resp, err := http.Get(e.srv.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != want {
			t.Errorf("%s = %d", path, resp.StatusCode)
		}
		if want == 200 && strings.HasSuffix(path, "amd64") && string(b) != "collector 1.2.0 amd64" {
			t.Errorf("%s served %q", path, b)
		}
	}

	// the collector reports a rollback: audited once, shown, retry bumps the attempt
	rb := map[string]any{"mode": "self", "state": "rolled_back", "from": "1.0.0", "to": "1.2.0", "attempt": 0, "error": "no heartbeat within 5m0s"}
	beat(tokA, "1.0.0", rb)
	beat(tokA, "1.0.0", rb)
	code, d = admin.do("GET", "/api/v1/tenants/acme/collectors", nil)
	row := d["collectors"].([]any)[0].(map[string]any)
	if u := row["update"].(map[string]any); code != 200 || u["target"] != "1.2.0" || u["ring"] != "lab" || u["available"] != true || u["verified"] != true {
		t.Errorf("update view: %v", row["update"])
	}
	if st := row["collector"].(map[string]any)["update"].(map[string]any); st["state"] != "rolled_back" {
		t.Errorf("reported state: %v", st)
	}
	if code, d := admin.do("PATCH", "/api/v1/tenants/acme/collectors/"+colA.ID, map[string]any{"update_retry": true}); code != 200 {
		t.Fatalf("retry: %d %v", code, d)
	}
	if off := beat(tokA, "1.0.0", rb)["update"].(map[string]any); off["attempt"] != float64(1) {
		t.Errorf("retry attempt: %v", off)
	}
	// client users see their collectors but not the rollout controls
	_, d = tadmin.do("GET", "/api/v1/tenants/acme/collectors", nil)
	if row := d["collectors"].([]any)[0].(map[string]any); row["update"] != nil {
		t.Errorf("client sees rollout: %v", row["update"])
	}

	audit, _ := e.m.ListAudit(ctx, meta.AllScope, time.Now().Add(-time.Hour), 100)
	counts := map[string]int{}
	for _, a := range audit {
		switch {
		case a.Resource == "settings" && a.ResourceID == settingCollectorUpdates:
			counts["rings"]++
			if !strings.Contains(a.Detail, "lab: hold → 1.2.0") || !strings.Contains(a.Detail, "all: hold → 1.1.0") {
				t.Errorf("ring audit detail %q", a.Detail)
			}
		case a.Resource == "tenant" && strings.Contains(a.Detail, "ring inherit → lab"):
			counts["tenant"]++
		case a.Resource == "collector" && strings.Contains(a.Detail, "pinned version none → 1.2.0"):
			counts["pin"]++
		case a.Resource == "collector" && strings.Contains(a.Detail, "retry update"):
			counts["retry"]++
		case a.Action == "self_update_rolled_back":
			counts["rollback"]++
			if a.UserEmail != "collector:acme-hq" || !strings.Contains(a.Detail, "1.0.0 → 1.2.0") {
				t.Errorf("rollback audit %+v", a)
			}
		}
	}
	for _, k := range []string{"rings", "tenant", "pin", "retry", "rollback"} {
		if counts[k] != 1 {
			t.Errorf("audit %s: %d entries", k, counts[k])
		}
	}
}

func TestCollectorReleaseUpload(t *testing.T) {
	priv := withReleaseKey(t)
	e := setup(t)
	e.s.Cfg.ReleasesDir = t.TempDir()
	admin := e.login("admin@bh.test")
	_, rogue, _ := ed25519.GenerateKey(rand.Reader)
	bin := []byte("collector 2.0.0")
	upload := func(c *client, bin []byte, sig []byte) int {
		var buf bytes.Buffer
		mw := multipart.NewWriter(&buf)
		fw, _ := mw.CreateFormFile("binary", "logged-collector-linux-amd64")
		fw.Write(bin)
		fw, _ = mw.CreateFormFile("signature", "logged-collector-linux-amd64.sig")
		fw.Write(sig)
		mw.Close()
		req, _ := http.NewRequest("POST", e.srv.URL+"/api/v1/collector-releases", &buf)
		req.Header.Set("Content-Type", mw.FormDataContentType())
		req.Header.Set("X-Requested-With", "logged")
		if c.key != "" {
			req.Header.Set("Authorization", "Bearer "+c.key)
		}
		resp, err := c.hc.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	good, _ := release.Sign(priv, "2.0.0", "amd64", bin)
	bad, _ := release.Sign(rogue, "2.0.0", "amd64", bin)
	if code := upload(admin, bin, bad); code != 400 {
		t.Errorf("untrusted key: %d", code)
	}
	if code := upload(admin, []byte("tampered"), good); code != 400 {
		t.Errorf("tampered binary: %d", code)
	}
	if code := upload(e.login("tadmin@acme.test"), bin, good); code != 403 {
		t.Errorf("tenant admin upload: %d", code)
	}
	if rel := e.s.collectorReleases()["2.0.0"]; rel != nil {
		t.Fatalf("rejected upload stored: %+v", rel)
	}
	// CI uploads with a provider-wide admin key; a client's key cannot
	ciKey, _, _ := e.m.CreateAPIKey(context.Background(), "", "ci", []string{meta.ScopeAdmin}, "test", 0)
	clientKey, _, _ := e.m.CreateAPIKey(context.Background(), "acme", "acme", []string{meta.ScopeAdmin}, "test", 0)
	if code := upload(e.keyClient(clientKey), bin, good); code != 403 {
		t.Errorf("client key upload: %d", code)
	}
	if code := upload(e.keyClient(ciKey), bin, good); code != 201 {
		t.Fatalf("upload: %d", code)
	}
	rel := e.s.collectorReleases()["2.0.0"]
	if rel == nil || !rel.Verified || len(rel.Arches) != 1 {
		t.Fatalf("release %+v", rel)
	}
}

func TestBundledReleaseImported(t *testing.T) {
	priv := withReleaseKey(t)
	e := setup(t)
	dl, rd := t.TempDir(), t.TempDir()
	bin := []byte("bundled build")
	sig, _ := release.Sign(priv, "3.0.0", "arm64", bin)
	os.WriteFile(filepath.Join(dl, "logged-collector-linux-arm64"), bin, 0o755)
	os.WriteFile(filepath.Join(dl, "logged-collector-linux-arm64.sig"), sig, 0o644)
	e.s.Cfg.DownloadsDir, e.s.Cfg.ReleasesDir = dl, rd
	e.s.importBundledRelease()
	if b, err := os.ReadFile(filepath.Join(rd, "3.0.0", "logged-collector-linux-arm64")); err != nil || string(b) != "bundled build" {
		t.Fatalf("not imported: %v", err)
	}
	rel := e.s.collectorReleases()["3.0.0"]
	if rel == nil || !rel.Bundled || !rel.Verified {
		t.Fatalf("%+v", rel)
	}
	// the installer can fetch the signature next to the binary
	resp, _ := http.Get(e.srv.URL + "/downloads/logged-collector-linux-arm64.sig")
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Errorf(".sig download: %d", resp.StatusCode)
	}
}
