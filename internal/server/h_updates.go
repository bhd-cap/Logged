package server

// Collector self-update: which version each collector should run, and the
// signed releases the headend hands out.
//
// Provider staff set a target version per rollout ring (for example lab,
// pilot, all). A collector's target comes from, in order: its own pinned
// version, its own ring, its client's pinned version, its client's ring, and
// finally the "all" ring. A ring with no version holds its collectors where
// they are. The heartbeat response offers the target when the collector runs
// something else; the collector checks the release signature itself.
//
// Releases live in Config.ReleasesDir/<version>/logged-collector-linux-<arch>
// with a .sig next to each. The build bundled with the server image (from
// Config.DownloadsDir) is copied there at startup, so earlier versions stay
// available after the headend is upgraded; others can be uploaded.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/bhd-cap/logged/internal/meta"
	"github.com/bhd-cap/logged/internal/release"
)

const settingCollectorUpdates = "collector_updates"

// DefaultRing is the ring every collector falls back to.
const DefaultRing = "all"

var ringNameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,31}$`)

type updateRing struct {
	Name    string `json:"name"`
	Version string `json:"version"` // "" = hold: no version is pushed
}

type updatePolicy struct {
	Rings []updateRing `json:"rings"`
}

func defaultUpdatePolicy() updatePolicy {
	return updatePolicy{Rings: []updateRing{{Name: "lab"}, {Name: "pilot"}, {Name: DefaultRing}}}
}

func (p updatePolicy) ring(name string) (updateRing, bool) {
	for _, r := range p.Rings {
		if r.Name == name {
			return r, true
		}
	}
	return updateRing{}, false
}

func (s *Server) updatePolicy(ctx context.Context) updatePolicy {
	var p updatePolicy
	if err := s.Meta.GetSetting(ctx, settingCollectorUpdates, &p); err != nil || len(p.Rings) == 0 {
		p = defaultUpdatePolicy()
	}
	if _, ok := p.ring(DefaultRing); !ok {
		p.Rings = append(p.Rings, updateRing{Name: DefaultRing})
	}
	return p
}

// updateTarget is the version a collector should run and why.
type updateTarget struct {
	Version string `json:"version"`
	Ring    string `json:"ring,omitempty"`
	Source  string `json:"source"` // collector, collector_ring, client, client_ring, default_ring
}

// resolveTarget picks a collector's target version (most specific setting wins).
// A ring that no longer exists is skipped.
func resolveTarget(p updatePolicy, t *meta.Tenant, c *meta.Collector) updateTarget {
	if c.UpdateVersion != "" {
		return updateTarget{Version: c.UpdateVersion, Source: "collector"}
	}
	if r, ok := p.ring(c.UpdateRing); ok && c.UpdateRing != "" {
		return updateTarget{Version: r.Version, Ring: r.Name, Source: "collector_ring"}
	}
	if t != nil && t.UpdateVersion != "" {
		return updateTarget{Version: t.UpdateVersion, Source: "client"}
	}
	if t != nil {
		if r, ok := p.ring(t.UpdateRing); ok && t.UpdateRing != "" {
			return updateTarget{Version: r.Version, Ring: r.Name, Source: "client_ring"}
		}
	}
	r, _ := p.ring(DefaultRing)
	return updateTarget{Version: r.Version, Ring: DefaultRing, Source: "default_ring"}
}

// ---------------------------------------------------------------------------
// releases on disk

type collectorRelease struct {
	Version  string   `json:"version"`
	Arches   []string `json:"arches"`
	Verified bool     `json:"verified"` // signatures check out against this server's release keys
	Bundled  bool     `json:"bundled"`  // shipped with this server image
	Key      string   `json:"key,omitempty"`
	paths    map[string]string
}

type releaseCache struct {
	mu   sync.Mutex
	at   time.Time
	list map[string]*collectorRelease
}

// importBundledRelease copies the collector builds shipped in the image into
// the releases directory (once per version) so they outlive the image.
func (s *Server) importBundledRelease() {
	if s.Cfg.DownloadsDir == "" || s.Cfg.ReleasesDir == "" {
		return
	}
	for _, arch := range release.Arches {
		name := release.BinaryName(arch)
		sig, err := os.ReadFile(filepath.Join(s.Cfg.DownloadsDir, name+".sig"))
		if err != nil {
			continue
		}
		m, _, err := release.Parse(sig)
		if err != nil || m.Arch != arch {
			slog.Warn("bundled collector signature unreadable", "file", name+".sig", "err", err)
			continue
		}
		dir := filepath.Join(s.Cfg.ReleasesDir, m.Version)
		if _, err := os.Stat(filepath.Join(dir, name+".sig")); err == nil {
			continue
		}
		if err := os.MkdirAll(dir, 0o755); err != nil {
			slog.Warn("releases directory not writable; only the bundled collector build is offered", "dir", s.Cfg.ReleasesDir, "err", err)
			return
		}
		if err := copyInto(filepath.Join(s.Cfg.DownloadsDir, name), filepath.Join(dir, name)); err != nil {
			slog.Warn("import bundled collector", "err", err)
			continue
		}
		if err := os.WriteFile(filepath.Join(dir, name+".sig"), sig, 0o644); err != nil {
			slog.Warn("import bundled collector", "err", err)
			continue
		}
		slog.Info("collector release available", "version", m.Version, "arch", arch)
	}
}

func copyInto(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	tmp := dst + ".tmp"
	out, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o644)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		os.Remove(tmp)
		return err
	}
	if err := out.Close(); err != nil {
		os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, dst)
}

// collectorReleases lists the builds on disk (cached briefly: heartbeats ask often).
func (s *Server) collectorReleases() map[string]*collectorRelease {
	s.releases.mu.Lock()
	defer s.releases.mu.Unlock()
	if s.releases.list != nil && time.Since(s.releases.at) < 30*time.Second {
		return s.releases.list
	}
	keys := release.TrustedKeys()
	out := map[string]*collectorRelease{}
	add := func(path string, bundled bool) {
		sig, err := os.ReadFile(path + ".sig")
		if err != nil {
			return
		}
		if _, err := os.Stat(path); err != nil {
			return
		}
		m, _, err := release.Parse(sig)
		if err != nil || release.BinaryName(m.Arch) != filepath.Base(path) {
			return
		}
		if !bundled && filepath.Base(filepath.Dir(path)) != m.Version {
			return
		}
		_, verr := release.Verify(keys, sig)
		r := out[m.Version]
		if r == nil {
			r = &collectorRelease{Version: m.Version, Verified: verr == nil, paths: map[string]string{}}
			out[m.Version] = r
		}
		if _, dup := r.paths[m.Arch]; dup {
			return
		}
		r.Verified = r.Verified && verr == nil
		r.Bundled = r.Bundled || bundled
		r.paths[m.Arch] = path
		r.Arches = append(r.Arches, m.Arch)
	}
	if s.Cfg.ReleasesDir != "" {
		ents, _ := os.ReadDir(s.Cfg.ReleasesDir)
		for _, e := range ents {
			if e.IsDir() && release.ValidVersion(e.Name()) {
				for _, arch := range release.Arches {
					add(filepath.Join(s.Cfg.ReleasesDir, e.Name(), release.BinaryName(arch)), false)
				}
			}
		}
	}
	if s.Cfg.DownloadsDir != "" {
		for _, arch := range release.Arches {
			add(filepath.Join(s.Cfg.DownloadsDir, release.BinaryName(arch)), true)
		}
		// mark the bundled version even when the copy in ReleasesDir came first
		for _, arch := range release.Arches {
			if sig, err := os.ReadFile(filepath.Join(s.Cfg.DownloadsDir, release.BinaryName(arch)+".sig")); err == nil {
				if m, _, err := release.Parse(sig); err == nil && out[m.Version] != nil {
					out[m.Version].Bundled = true
				}
			}
		}
	}
	for _, r := range out {
		sort.Strings(r.Arches)
		if len(keys) > 0 {
			var ids []string
			for _, k := range keys {
				ids = append(ids, release.KeyID(k))
			}
			r.Key = strings.Join(ids, ",")
		}
	}
	s.releases.list, s.releases.at = out, time.Now()
	return out
}

func (s *Server) forgetReleases() {
	s.releases.mu.Lock()
	s.releases.list = nil
	s.releases.mu.Unlock()
}

func releaseURL(version, arch string) string {
	return "/downloads/releases/" + version + "/" + release.BinaryName(arch)
}

// GET /downloads/releases/{version}/{file} — public like /downloads/ (the
// binaries hold no secrets; collectors verify the signature themselves).
func (s *Server) downloadRelease(w http.ResponseWriter, r *http.Request) {
	version, name := r.PathValue("version"), r.PathValue("file")
	rel := s.collectorReleases()[version]
	if rel == nil {
		writeErr(w, http.StatusNotFound, "not found")
		return
	}
	for arch, p := range rel.paths {
		switch name {
		case release.BinaryName(arch):
			w.Header().Set("Content-Type", "application/octet-stream")
			w.Header().Set("Content-Disposition", `attachment; filename="`+name+`"`)
			w.Header().Set("Cache-Control", "no-cache")
			http.ServeFile(w, r, p)
			return
		case release.BinaryName(arch) + ".sig":
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			w.Header().Set("Cache-Control", "no-cache")
			http.ServeFile(w, r, p+".sig")
			return
		}
	}
	writeErr(w, http.StatusNotFound, "not found")
}

// offerFor is the heartbeat's "update" object, or nil.
func (s *Server) offerFor(ctx context.Context, c *meta.Collector, running string) map[string]any {
	if c.Arch == "" {
		return nil // collectors from before self-update
	}
	t, _ := s.Meta.GetTenant(ctx, meta.AllScope, c.TenantID)
	tgt := resolveTarget(s.updatePolicy(ctx), t, c)
	if tgt.Version == "" || tgt.Version == running {
		return nil
	}
	rel := s.collectorReleases()[tgt.Version]
	if rel == nil || rel.paths[c.Arch] == "" || (!rel.Verified && len(release.TrustedKeys()) > 0) {
		return nil
	}
	u := releaseURL(tgt.Version, c.Arch)
	return map[string]any{"version": tgt.Version, "url": u, "sig_url": u + ".sig", "attempt": c.UpdateAttempt}
}

// auditCollectorUpdate records what a collector reports about an update once.
func (s *Server) auditCollectorUpdate(ctx context.Context, r *http.Request, c *meta.Collector, prev *meta.CollectorUpdate) {
	u := c.Update
	if u == nil {
		return
	}
	switch u.State {
	case "updated", "rolled_back", "failed", "image_update_needed":
	default:
		return
	}
	if prev != nil && prev.State == u.State && prev.To == u.To && prev.Attempt == u.Attempt {
		return
	}
	detail := fmt.Sprintf("%s → %s", firstNonEmpty(u.From, "?"), firstNonEmpty(u.To, "?"))
	if u.Error != "" {
		detail += ": " + truncate(u.Error, 300)
	}
	e := meta.AuditEntry{TenantID: c.TenantID, UserEmail: "collector:" + c.Name, Action: "self_update_" + u.State, Resource: "collector",
		ResourceID: c.ID, Detail: detail, IP: clientIP(r, s.Cfg.TrustProxy)}
	if err := s.Meta.Audit(ctx, e); err != nil {
		slog.Warn("audit write failed", "err", err)
	}
}

// updateView is the dashboard's per-collector update summary.
func updateView(p updatePolicy, t *meta.Tenant, c *meta.Collector, rels map[string]*collectorRelease) map[string]any {
	tgt := resolveTarget(p, t, c)
	out := map[string]any{"target": tgt.Version, "ring": tgt.Ring, "source": tgt.Source}
	if rel := rels[tgt.Version]; rel != nil {
		out["available"] = c.Arch == "" || rel.paths[c.Arch] != ""
		out["verified"] = rel.Verified
	} else {
		out["available"] = false
	}
	return out
}

// collectorUpdateViews adds "update" to collector rows (provider staff only).
func (s *Server) collectorUpdateViews(ctx context.Context, cs []meta.Collector) map[string]map[string]any {
	p := s.updatePolicy(ctx)
	rels := s.collectorReleases()
	tenants := map[string]*meta.Tenant{}
	out := map[string]map[string]any{}
	for i := range cs {
		c := &cs[i]
		t, ok := tenants[c.TenantID]
		if !ok {
			t, _ = s.Meta.GetTenant(ctx, meta.AllScope, c.TenantID)
			tenants[c.TenantID] = t
		}
		out[c.ID] = updateView(p, t, c, rels)
	}
	return out
}

// ---------------------------------------------------------------------------
// dashboard API

func requireProvider(rc *reqCtx) error {
	if !rc.P.IsProvider() {
		return errf(403, "collector versions are managed by BlackHawk staff")
	}
	return nil
}

func sortedReleases(m map[string]*collectorRelease) []*collectorRelease {
	out := make([]*collectorRelease, 0, len(m))
	for _, r := range m {
		out = append(out, r)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Version > out[j].Version })
	return out
}

// GET /api/v1/collector-updates
func (s *Server) getCollectorUpdates(w http.ResponseWriter, r *http.Request, rc *reqCtx) error {
	if err := requireProvider(rc); err != nil {
		return err
	}
	ts, err := s.Meta.ListTenants(r.Context(), rc.MS)
	if err != nil {
		return err
	}
	var tenants []map[string]any
	for _, t := range ts {
		tenants = append(tenants, map[string]any{"id": t.ID, "name": t.Name, "update_ring": t.UpdateRing, "update_version": t.UpdateVersion})
	}
	var keys []string
	for _, k := range release.TrustedKeys() {
		keys = append(keys, release.KeyID(k))
	}
	writeJSON(w, 200, map[string]any{"rings": s.updatePolicy(r.Context()).Rings, "releases": sortedReleases(s.collectorReleases()),
		"tenants": tenants, "keys": keys, "uploads": s.Cfg.ReleasesDir != "" && len(keys) > 0})
	return nil
}

func (s *Server) knownVersion(v string) error {
	if v == "" {
		return nil
	}
	if !release.ValidVersion(v) {
		return errf(400, "invalid version %q", v)
	}
	rel := s.collectorReleases()[v]
	if rel == nil {
		return errf(400, "this headend has no signed collector build %s", v)
	}
	if !rel.Verified && len(release.TrustedKeys()) > 0 {
		return errf(400, "collector build %s is not signed with this server's release key; collectors would refuse it", v)
	}
	return nil
}

// PUT /api/v1/collector-updates {rings: [{name, version}]}
func (s *Server) putCollectorUpdates(w http.ResponseWriter, r *http.Request, rc *reqCtx) error {
	if err := requireProvider(rc); err != nil {
		return err
	}
	var b updatePolicy
	if err := decode(r, &b); err != nil {
		return err
	}
	seen := map[string]bool{}
	for _, ring := range b.Rings {
		if !ringNameRe.MatchString(ring.Name) {
			return errf(400, "ring names are lowercase letters, digits and dashes (%q)", ring.Name)
		}
		if seen[ring.Name] {
			return errf(400, "ring %q is listed twice", ring.Name)
		}
		seen[ring.Name] = true
		if err := s.knownVersion(ring.Version); err != nil {
			return err
		}
	}
	if !seen[DefaultRing] {
		return errf(400, "the %q ring is required", DefaultRing)
	}
	if len(b.Rings) > 20 {
		return errf(400, "at most 20 rings")
	}
	old := s.updatePolicy(r.Context())
	if err := s.Meta.PutSetting(r.Context(), settingCollectorUpdates, b); err != nil {
		return err
	}
	var changes []string
	for _, ring := range b.Rings {
		prev, ok := old.ring(ring.Name)
		switch {
		case !ok:
			changes = append(changes, fmt.Sprintf("%s added (%s)", ring.Name, firstNonEmpty(ring.Version, "hold")))
		case prev.Version != ring.Version:
			changes = append(changes, fmt.Sprintf("%s: %s → %s", ring.Name, firstNonEmpty(prev.Version, "hold"), firstNonEmpty(ring.Version, "hold")))
		}
	}
	for _, ring := range old.Rings {
		if !seen[ring.Name] {
			changes = append(changes, ring.Name+" removed")
		}
	}
	if len(changes) > 0 {
		s.audit(r, rc, "", "update", "settings", settingCollectorUpdates, "collector rings: "+strings.Join(changes, "; "))
	}
	return s.getCollectorUpdates(w, r, rc)
}

// PUT /api/v1/tenants/{tenant}/collector-update {update_ring, update_version}
func (s *Server) putTenantCollectorUpdate(w http.ResponseWriter, r *http.Request, rc *reqCtx) error {
	if err := requireProvider(rc); err != nil {
		return err
	}
	var b struct {
		UpdateRing    string `json:"update_ring"`
		UpdateVersion string `json:"update_version"`
	}
	if err := decode(r, &b); err != nil {
		return err
	}
	if err := s.checkAssignment(r.Context(), b.UpdateRing, b.UpdateVersion); err != nil {
		return err
	}
	t, err := s.Meta.GetTenant(r.Context(), rc.MS, rc.Tenant)
	if err != nil {
		return err
	}
	detail := assignmentChange(t.UpdateRing, t.UpdateVersion, b.UpdateRing, b.UpdateVersion)
	t.UpdateRing, t.UpdateVersion = b.UpdateRing, b.UpdateVersion
	if err := s.Meta.PutTenant(r.Context(), t); err != nil {
		return err
	}
	if detail != "" {
		s.audit(r, rc, t.ID, "update", "tenant", t.ID, "collector updates: "+detail)
	}
	writeJSON(w, 200, map[string]any{"id": t.ID, "update_ring": t.UpdateRing, "update_version": t.UpdateVersion})
	return nil
}

func (s *Server) checkAssignment(ctx context.Context, ring, version string) error {
	if ring != "" {
		if _, ok := s.updatePolicy(ctx).ring(ring); !ok {
			return errf(400, "no ring named %q", ring)
		}
	}
	return s.knownVersion(version)
}

func assignmentChange(oldRing, oldVer, ring, ver string) string {
	var ch []string
	if oldRing != ring {
		ch = append(ch, fmt.Sprintf("ring %s → %s", firstNonEmpty(oldRing, "inherit"), firstNonEmpty(ring, "inherit")))
	}
	if oldVer != ver {
		ch = append(ch, fmt.Sprintf("pinned version %s → %s", firstNonEmpty(oldVer, "none"), firstNonEmpty(ver, "none")))
	}
	return strings.Join(ch, ", ")
}

// POST /api/v1/collector-releases — multipart: "binary" and "signature" for
// one architecture. The signature must verify against this server's release
// keys; the version and arch come from it.
func (s *Server) uploadCollectorRelease(w http.ResponseWriter, r *http.Request, rc *reqCtx) error {
	if err := requireProvider(rc); err != nil {
		return err
	}
	if s.Cfg.ReleasesDir == "" {
		return errf(400, "no releases directory is configured (LOGGED_RELEASES_DIR)")
	}
	keys := release.TrustedKeys()
	if len(keys) == 0 {
		return errf(400, "this server was built without a release key, so it cannot check uploads")
	}
	if err := r.ParseMultipartForm(32 << 20); err != nil {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			return err
		}
		return errf(400, "expected multipart form with binary and signature: %v", err)
	}
	defer r.MultipartForm.RemoveAll()
	sf, _, err := r.FormFile("signature")
	if err != nil {
		return errf(400, "signature file is required")
	}
	sig, err := io.ReadAll(io.LimitReader(sf, 8192))
	sf.Close()
	if err != nil {
		return err
	}
	m, err := release.Verify(keys, sig)
	if err != nil {
		return errf(400, "signature rejected: %v", err)
	}
	bf, _, err := r.FormFile("binary")
	if err != nil {
		return errf(400, "binary file is required")
	}
	defer bf.Close()
	dir := filepath.Join(s.Cfg.ReleasesDir, m.Version)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	name := release.BinaryName(m.Arch)
	tmp, err := os.CreateTemp(dir, ".upload-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	h := sha256.New()
	if _, err := io.Copy(io.MultiWriter(tmp, h), bf); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := release.Check(keys, sig, m.Version, m.Arch, hex.EncodeToString(h.Sum(nil))); err != nil {
		return errf(400, "signature rejected: %v", err)
	}
	if err := os.Chmod(tmp.Name(), 0o644); err != nil {
		return err
	}
	if err := os.Rename(tmp.Name(), filepath.Join(dir, name)); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, name+".sig"), sig, 0o644); err != nil {
		return err
	}
	s.forgetReleases()
	s.audit(r, rc, "", "upload", "collector_release", m.Version, fmt.Sprintf("%s %s (sha256 %s…)", m.Version, m.Arch, m.SHA256[:12]))
	writeJSON(w, 201, map[string]any{"version": m.Version, "arch": m.Arch})
	return nil
}
