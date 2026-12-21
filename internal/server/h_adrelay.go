package server

import (
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/bhd-cap/logged/internal/auth"
	"github.com/bhd-cap/logged/internal/directory"
	"github.com/bhd-cap/logged/internal/meta"
)

// authRelay passes Active Directory sign-ins to on-site collectors. Each
// collector that relays keeps a long-poll open; a sign-in goes to the first
// of the connection's collectors that is waiting. Jobs live in memory only.
// (With several server replicas, the collector and the sign-in must reach
// the same replica: run one server, or route collectors to it.)
type authRelay struct {
	mu      sync.Mutex
	waiting map[string][]chan *relayJob // collector id -> parked long-polls
	pending map[string]*relayJob        // job id -> job
}

type relayJob struct {
	id        string
	payload   map[string]any // what the collector receives
	collector string
	done      chan json.RawMessage
}

func newAuthRelay() *authRelay {
	return &authRelay{waiting: map[string][]chan *relayJob{}, pending: map[string]*relayJob{}}
}

var errNoRelay = errors.New("no collector for this directory is online; check that the collector is running and can reach the cloud")

// park waits for a job for one collector until ctx ends.
func (a *authRelay) park(ctx context.Context, collector string) *relayJob {
	ch := make(chan *relayJob, 1)
	a.mu.Lock()
	a.waiting[collector] = append(a.waiting[collector], ch)
	a.mu.Unlock()
	select {
	case j := <-ch:
		return j
	case <-ctx.Done():
		a.mu.Lock()
		list := a.waiting[collector]
		for i, c := range list {
			if c == ch {
				a.waiting[collector] = append(list[:i:i], list[i+1:]...)
				break
			}
		}
		a.mu.Unlock()
		select { // a job may have arrived as we gave up
		case j := <-ch:
			return j
		default:
			return nil
		}
	}
}

// dispatch hands a job to one of the collectors and waits for the answer.
// build makes the payload from the job id.
func (a *authRelay) dispatch(ctx context.Context, collectors []string, build func(id string) map[string]any) (json.RawMessage, error) {
	id := auth.RandomString(24)
	job := &relayJob{id: id, payload: build(id), done: make(chan json.RawMessage, 1)}
	// a collector between two long-polls reconnects within a moment
	deadline := time.Now().Add(3 * time.Second)
	for {
		a.mu.Lock()
		for _, c := range collectors {
			if list := a.waiting[c]; len(list) > 0 {
				ch := list[0]
				a.waiting[c] = list[1:]
				job.collector = c
				a.pending[id] = job
				ch <- job
				break
			}
		}
		a.mu.Unlock()
		if job.collector != "" {
			break
		}
		if time.Now().After(deadline) {
			return nil, errNoRelay
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(100 * time.Millisecond):
		}
	}
	defer func() {
		a.mu.Lock()
		delete(a.pending, id)
		a.mu.Unlock()
	}()
	select {
	case res := <-job.done:
		return res, nil
	case <-ctx.Done():
		return nil, errors.New("the collector didn't answer in time")
	}
}

// complete delivers a collector's answer to the waiting request.
func (a *authRelay) complete(collector, id string, res json.RawMessage) bool {
	a.mu.Lock()
	job := a.pending[id]
	a.mu.Unlock()
	if job == nil || job.collector != collector { // only the collector that got the job may answer it
		return false
	}
	select {
	case job.done <- res:
		return true
	default:
		return false
	}
}

// GET /api/v1/collectors/auth-wait — a collector's long-poll for sign-ins and DNS lookups (collector token).
func (s *Server) collectorAuthWait(w http.ResponseWriter, r *http.Request) {
	c, err := s.Meta.VerifyCollectorToken(r.Context(), bearer(r))
	if err != nil {
		writeErr(w, 401, "invalid collector token")
		return
	}
	if !s.relaysFor(r.Context(), c.ID, c.TenantID) {
		writeErr(w, 403, "this collector doesn't relay sign-ins")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 25*time.Second)
	defer cancel()
	job := s.relay.park(ctx, c.ID)
	if job == nil {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, 200, job.payload)
}

// POST /api/v1/collectors/auth-result (and dns-result) — the collector's answer.
func (s *Server) collectorAuthResult(w http.ResponseWriter, r *http.Request) {
	c, err := s.Meta.VerifyCollectorToken(r.Context(), bearer(r))
	if err != nil {
		writeErr(w, 401, "invalid collector token")
		return
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, 4<<20))
	var head struct {
		ID string `json:"id"`
	}
	if err != nil || json.Unmarshal(raw, &head) != nil || head.ID == "" {
		writeErr(w, 400, "bad result")
		return
	}
	if !s.relay.complete(c.ID, head.ID, raw) {
		writeErr(w, 404, "no such sign-in (it may have timed out)")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// relaysFor reports whether this collector should keep a long-poll open:
// an enabled AD connection uses it, or its client has internal DNS servers
// for reverse lookups.
func (s *Server) relaysFor(ctx context.Context, collectorID, tenant string) bool {
	if tenant != "" {
		if t, err := s.Meta.GetTenant(ctx, meta.AllScope, tenant); err == nil && len(t.DNSServers) > 0 {
			return true
		}
	}
	st := s.loadSSO(ctx)
	for _, c := range st.Connections {
		if c.Type == "ad" && c.Enabled && (c.TenantID == "" || c.TenantID == tenant) {
			for _, id := range c.CollectorIDs {
				if id == collectorID {
					return true
				}
			}
		}
	}
	return false
}

// directorySyncFor returns the directory syncs this collector runs (it must
// be the first collector listed on the connection) and a version that
// changes whenever any of them does.
func (s *Server) directorySyncFor(ctx context.Context, collectorID, tenant string) ([]directory.SyncJob, int) {
	st := s.loadSSO(ctx)
	var jobs []directory.SyncJob
	ver := 0
	for _, c := range st.Connections {
		if c.Type != "ad" || c.LDAP == nil || c.TenantID == "" || c.TenantID != tenant || len(c.CollectorIDs) == 0 || c.CollectorIDs[0] != collectorID {
			continue
		}
		ver += c.SyncVersion*7919 + len(c.ID) // any change moves it
		if !c.Enabled || !c.SyncEnabled {
			continue
		}
		pw, err := s.Meta.Crypter().Decrypt(c.SyncSecretEnc)
		if err != nil {
			slog.Warn("directory sync: the service account password can't be read; save it again", "connection", c.ID)
			continue
		}
		jobs = append(jobs, directory.SyncJob{Connection: c.ID, Config: *c.LDAP, BindDN: c.SyncBindDN, Password: string(pw), IntervalHours: 6})
	}
	return jobs, ver
}

// POST /api/v1/collectors/directory — a collector uploads a directory sync (gzip JSON).
func (s *Server) collectorDirectory(w http.ResponseWriter, r *http.Request) {
	col, err := s.Meta.VerifyCollectorToken(r.Context(), bearer(r))
	if err != nil {
		writeErr(w, 401, "invalid collector token")
		return
	}
	var body io.Reader = io.LimitReader(r.Body, 64<<20)
	if r.Header.Get("Content-Encoding") == "gzip" {
		gz, err := gzip.NewReader(body)
		if err != nil {
			writeErr(w, 400, "bad gzip")
			return
		}
		defer gz.Close()
		body = io.LimitReader(gz, 512<<20)
	}
	var res directory.SyncResult
	if err := json.NewDecoder(body).Decode(&res); err != nil {
		writeErr(w, 400, "bad directory upload")
		return
	}
	st := s.loadSSO(r.Context())
	c := st.conn(res.Connection)
	if c == nil || c.Type != "ad" || c.TenantID != col.TenantID || len(c.CollectorIDs) == 0 || c.CollectorIDs[0] != col.ID || !c.SyncEnabled {
		writeErr(w, 403, "this collector doesn't sync that directory")
		return
	}
	if res.Error != "" {
		slog.Warn("directory sync failed on the collector", "connection", c.ID, "collector", col.Name, "err", res.Error)
		_ = s.updateSSO(r.Context(), func(st *ssoSettings) error {
			if cc := st.conn(c.ID); cc != nil {
				cc.SyncError, cc.SyncAt = truncate(res.Error, 500), time.Now().UTC()
			}
			return nil
		})
		w.WriteHeader(http.StatusNoContent)
		return
	}
	ids := make([]meta.Identity, 0, len(res.Accounts))
	for _, a := range res.Accounts {
		ids = append(ids, meta.Identity{ExternalID: a.GUID, UPN: a.UPN, Email: a.Mail, SAM: a.SAM, DisplayName: a.DisplayName, Kind: "member",
			Enabled: a.Enabled, Privileged: len(a.Privileged) > 0, PrivilegedVia: a.Privileged, Groups: a.Groups,
			LastLogon: a.LastLogon, PasswordSet: a.PasswordSet, Created: a.Created})
	}
	domain := firstNonEmpty(strings.ToLower(res.Domain), directory.DomainOf(c.LDAP.BaseDN))
	if err := s.onDirectorySync(r.Context(), c.TenantID, "ad", domain, ids); err != nil {
		writeErr(w, 500, "internal error")
		return
	}
	_ = s.updateSSO(r.Context(), func(st *ssoSettings) error {
		if cc := st.conn(c.ID); cc != nil {
			cc.SyncError, cc.SyncAt, cc.SyncCount = "", time.Now().UTC(), len(ids)
		}
		return nil
	})
	w.WriteHeader(http.StatusNoContent)
}
