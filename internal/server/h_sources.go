package server

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/bhd-cap/logged/internal/scanner"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/bhd-cap/logged/internal/connectors"
	"github.com/bhd-cap/logged/internal/meta"
	"github.com/bhd-cap/logged/internal/release"
	"github.com/bhd-cap/logged/internal/schema"
)

// ---------------------------------------------------------------------------
// collectors (management)

func (s *Server) listCollectors(w http.ResponseWriter, r *http.Request, rc *reqCtx) error {
	cs, err := s.Meta.ListCollectors(r.Context(), rc.MS)
	if err != nil {
		return err
	}
	now := time.Now()
	var upd map[string]map[string]any
	if rc.P.IsProvider() {
		upd = s.collectorUpdateViews(r.Context(), cs)
	}
	out := make([]map[string]any, 0, len(cs))
	for _, c := range cs {
		row := map[string]any{"collector": c.Public(), "status": c.Status(now)}
		if u := upd[c.ID]; u != nil {
			row["update"] = u
		}
		out = append(out, row)
	}
	writeJSON(w, 200, map[string]any{"collectors": out})
	return nil
}

func (s *Server) createCollector(w http.ResponseWriter, r *http.Request, rc *reqCtx) error {
	if rc.Tenant == "all" {
		return errf(400, "collectors belong to one tenant")
	}
	var b struct {
		Name   string `json:"name"`
		Site   string `json:"site"`
		Config string `json:"config"`
	}
	if err := decode(r, &b); err != nil {
		return err
	}
	if strings.TrimSpace(b.Name) == "" {
		return errf(400, "name is required")
	}
	if b.Config != "" {
		if err := validateCollectorConfig(b.Config); err != nil {
			return err
		}
	}
	tok, c, err := s.Meta.CreateCollector(r.Context(), rc.Tenant, b.Name, b.Site)
	if err != nil {
		return err
	}
	if b.Config != "" {
		c.Config, c.ConfigVersion = b.Config, 1
		if err := s.Meta.PutCollector(r.Context(), c); err != nil {
			return err
		}
	}
	s.audit(r, rc, rc.Tenant, "create", "collector", c.ID, c.Name)
	writeJSON(w, 201, map[string]any{"collector": c.Public(), "token": tok, "install": s.installHints(tok),
		"note": "Store this token now; it cannot be shown again."})
	return nil
}

func (s *Server) installHints(tok string) map[string]string {
	u := firstNonEmpty(s.Cfg.PublicURL, "https://logged.example.com")
	return map[string]string{
		"docker": "docker run -d --name logged-collector --restart unless-stopped --network host -v logged-spool:/var/lib/logged " +
			"-e LOGGED_URL=" + u + " -e LOGGED_TOKEN=" + tok + " ghcr.io/bhd-cap/logged-collector:latest",
		"lxc": "curl -fsSL " + u + "/downloads/install-collector.sh | sudo LOGGED_URL=" + u + " LOGGED_TOKEN=" + tok + " bash",
	}
}

// validateCollectorConfig checks the centrally managed inputs document.
func validateCollectorConfig(src string) error {
	if len(src) > 256<<10 {
		return errf(400, "config too large")
	}
	var doc struct {
		Inputs []struct {
			Type   string `yaml:"type"`
			Listen string `yaml:"listen"`
			Path   string `yaml:"path"`
		} `yaml:"inputs"`
	}
	if err := yaml.Unmarshal([]byte(src), &doc); err != nil {
		return errf(400, "config is not valid YAML: %v", err)
	}
	for i, in := range doc.Inputs {
		switch in.Type {
		case "syslog", "netflow", "http", "file":
		default:
			return errf(400, "input %d: unknown type %q", i+1, in.Type)
		}
		if in.Type != "file" && in.Listen == "" {
			return errf(400, "input %d: listen is required", i+1)
		}
	}
	return nil
}

func (s *Server) updateCollector(w http.ResponseWriter, r *http.Request, rc *reqCtx) error {
	c, err := s.Meta.GetCollector(r.Context(), rc.MS, r.PathValue("id"))
	if err != nil {
		return err
	}
	var b struct {
		Name   *string         `json:"name"`
		Site   *string         `json:"site"`
		Config *string         `json:"config"`
		Scan   json.RawMessage `json:"scan"` // scanner.Settings, or null to remove; absent = unchanged
		// self-update (provider staff only)
		UpdateRing    *string `json:"update_ring"`
		UpdateVersion *string `json:"update_version"`
		UpdateRetry   bool    `json:"update_retry"`
	}
	if err := decode(r, &b); err != nil {
		return err
	}
	var updDetail []string
	if b.UpdateRing != nil || b.UpdateVersion != nil || b.UpdateRetry {
		if err := requireProvider(rc); err != nil {
			return err
		}
		ring, ver := c.UpdateRing, c.UpdateVersion
		if b.UpdateRing != nil {
			ring = *b.UpdateRing
		}
		if b.UpdateVersion != nil {
			ver = *b.UpdateVersion
		}
		if err := s.checkAssignment(r.Context(), ring, ver); err != nil {
			return err
		}
		if d := assignmentChange(c.UpdateRing, c.UpdateVersion, ring, ver); d != "" {
			updDetail = append(updDetail, d)
		}
		c.UpdateRing, c.UpdateVersion = ring, ver
		if b.UpdateRetry {
			c.UpdateAttempt++
			updDetail = append(updDetail, fmt.Sprintf("retry update (attempt %d)", c.UpdateAttempt))
		}
	}
	if len(b.Scan) > 0 {
		var set *scanner.Settings
		if string(b.Scan) != "null" {
			set = &scanner.Settings{}
			dec := json.NewDecoder(bytes.NewReader(b.Scan))
			dec.DisallowUnknownFields()
			if err := dec.Decode(set); err != nil {
				return errf(400, "scan: %v", err)
			}
			if err := set.Validate(); err != nil {
				return errf(400, "scan: %v", err)
			}
			if set.AllowPublic && !rc.P.IsProvider() {
				return errf(403, "only BlackHawk staff can allow scanning of public addresses")
			}
			if set.Nuclei != nil && strings.ContainsAny(set.Nuclei.Path, " ;|&$`") {
				return errf(400, "scan: nuclei path may not contain shell characters")
			}
		}
		c.Scan = set
		c.ScanVersion++
	}
	if b.Name != nil {
		c.Name = *b.Name
	}
	if b.Site != nil {
		c.Site = *b.Site
	}
	if b.Config != nil {
		if *b.Config != "" {
			if err := validateCollectorConfig(*b.Config); err != nil {
				return err
			}
		}
		c.Config = *b.Config
		c.ConfigVersion++
	}
	if err := s.Meta.PutCollector(r.Context(), c); err != nil {
		return err
	}
	detail := c.Name
	if len(updDetail) > 0 {
		detail += ": collector updates: " + strings.Join(updDetail, ", ")
	}
	s.audit(r, rc, c.TenantID, "update", "collector", c.ID, detail)
	writeJSON(w, 200, map[string]any{"collector": c.Public()})
	return nil
}

func (s *Server) rotateCollector(w http.ResponseWriter, r *http.Request, rc *reqCtx) error {
	tok, c, err := s.Meta.RotateCollectorToken(r.Context(), rc.MS, r.PathValue("id"))
	if err != nil {
		return err
	}
	s.audit(r, rc, c.TenantID, "rotate", "collector", c.ID, c.Name)
	writeJSON(w, 200, map[string]any{"collector": c.Public(), "token": tok, "install": s.installHints(tok)})
	return nil
}

func (s *Server) deleteCollector(w http.ResponseWriter, r *http.Request, rc *reqCtx) error {
	if err := s.Meta.DeleteCollector(r.Context(), rc.MS, r.PathValue("id")); err != nil {
		return err
	}
	s.audit(r, rc, rc.Tenant, "delete", "collector", r.PathValue("id"), "")
	writeJSON(w, 200, map[string]string{"status": "deleted"})
	return nil
}

// ---------------------------------------------------------------------------
// collector data plane

func bearer(r *http.Request) string {
	h := r.Header.Get("Authorization")
	if strings.HasPrefix(h, "Bearer ") {
		return strings.TrimSpace(h[7:])
	}
	return ""
}

func bodyReader(r *http.Request) (io.Reader, func(), error) {
	if strings.EqualFold(r.Header.Get("Content-Encoding"), "gzip") {
		zr, err := gzip.NewReader(r.Body)
		if err != nil {
			return nil, nil, err
		}
		// cap decompressed size (zip-bomb guard)
		return io.LimitReader(zr, 512<<20), func() { zr.Close() }, nil
	}
	return r.Body, func() {}, nil
}

// POST /api/v1/ingest/collector — NDJSON (optionally gzip) of RawEvent.
func (s *Server) ingestCollector(w http.ResponseWriter, r *http.Request) {
	c, err := s.Meta.VerifyCollectorToken(r.Context(), bearer(r))
	if err != nil {
		writeErr(w, 401, "invalid collector token")
		return
	}
	if !s.Pipe.KnownTenant(c.TenantID) {
		writeErr(w, 403, "tenant inactive")
		return
	}
	rd, done, err := bodyReader(r)
	if err != nil {
		writeErr(w, 400, "bad gzip body")
		return
	}
	defer done()
	sc := bufio.NewScanner(rd)
	sc.Buffer(make([]byte, 0, 256<<10), 4<<20)
	batch := make([]schema.RawEvent, 0, 1000)
	total, bad := 0, 0
	flush := func() error {
		if len(batch) == 0 {
			return nil
		}
		n, err := s.Pipe.SubmitRaw(c.TenantID, c.ID, batch)
		total += n
		batch = batch[:0]
		return err
	}
	for sc.Scan() {
		line := sc.Bytes()
		if len(line) == 0 {
			continue
		}
		var re schema.RawEvent
		if err := json.Unmarshal(line, &re); err != nil || re.Raw == "" {
			bad++
			continue
		}
		if re.ReceivedAt.IsZero() {
			re.ReceivedAt = time.Now().UTC()
		}
		batch = append(batch, re)
		if len(batch) == cap(batch) {
			if err := flush(); err != nil {
				s.backpressure(w, total)
				return
			}
		}
	}
	if err := sc.Err(); err != nil {
		writeErr(w, 400, "read error: "+err.Error())
		return
	}
	if err := flush(); err != nil {
		s.backpressure(w, total)
		return
	}
	writeJSON(w, 200, map[string]int{"accepted": total, "rejected": bad})
}

func (s *Server) backpressure(w http.ResponseWriter, accepted int) {
	w.Header().Set("Retry-After", "5")
	writeJSON(w, 503, map[string]any{"error": "ingest queue full, retry later", "accepted": accepted})
}

// POST /api/v1/collectors/heartbeat
func (s *Server) collectorHeartbeat(w http.ResponseWriter, r *http.Request) {
	c, err := s.Meta.VerifyCollectorToken(r.Context(), bearer(r))
	if err != nil {
		writeErr(w, 401, "invalid collector token")
		return
	}
	var b struct {
		Version          string                `json:"version"`
		Hostname         string                `json:"hostname"`
		IP               string                `json:"ip"`
		ConfigVersion    int                   `json:"config_version"`
		ScanVersion      int                   `json:"scan_version"`
		DirectoryVersion int                   `json:"directory_version"`
		Stats            meta.CollectorStats   `json:"stats"`
		OS               string                `json:"os"`
		Arch             string                `json:"arch"`
		Update           *meta.CollectorUpdate `json:"update"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&b); err != nil {
		writeErr(w, 400, "bad heartbeat")
		return
	}
	c.Version, c.Hostname, c.Stats, c.LastSeen = truncate(b.Version, 64), truncate(b.Hostname, 255), b.Stats, time.Now().UTC()
	c.IP = firstNonEmpty(b.IP, clientIP(r, s.Cfg.TrustProxy))
	if len(c.Stats.Sources) > 200 {
		c.Stats.Sources = c.Stats.Sources[:200]
	}
	prevUpdate := c.Update
	c.OS, c.Arch, c.Update = truncate(b.OS, 16), "", b.Update
	if release.ValidArch(b.Arch) {
		c.Arch = b.Arch
	}
	if u := c.Update; u != nil {
		u.Mode, u.Reason, u.Key, u.State = truncate(u.Mode, 16), truncate(u.Reason, 300), truncate(u.Key, 200), truncate(u.State, 32)
		u.From, u.To, u.Error = truncate(u.From, 64), truncate(u.To, 64), truncate(u.Error, 500)
	}
	if err := s.Meta.PutCollector(r.Context(), c); err != nil {
		writeErr(w, 500, "internal error")
		return
	}
	s.auditCollectorUpdate(r.Context(), r, c, prevUpdate)
	resp := map[string]any{"server_time": time.Now().UTC(), "config_version": c.ConfigVersion, "collector_id": c.ID, "tenant_id": c.TenantID}
	if c.ConfigVersion != b.ConfigVersion {
		resp["config"] = c.Config
	}
	if s.relaysFor(r.Context(), c.ID, c.TenantID) {
		resp["auth_relay"] = true // keep a long-poll open for Active Directory sign-ins
	}
	if ds, ver := s.directorySyncFor(r.Context(), c.ID, c.TenantID); ver > 0 {
		resp["directory_version"] = ver
		if ver != b.DirectoryVersion {
			resp["directory"] = ds // null switches directory sync off
		}
	}
	if off := s.offerFor(r.Context(), c, b.Version); off != nil {
		resp["update"] = off
	}
	if c.ScanVersion > 0 {
		resp["scan_version"] = c.ScanVersion
		resp["scan_request"] = c.ScanRequest
		if c.ScanVersion != b.ScanVersion {
			resp["scan"] = c.Scan // null switches scanning off
		}
	}
	writeJSON(w, 200, resp)
}

// ---------------------------------------------------------------------------
// push ingest (API key with ingest scope)

// POST /api/v1/ingest/events?format=json|raw|event&source_type=…
func (s *Server) ingestEvents(w http.ResponseWriter, r *http.Request, rc *reqCtx) error {
	tenant := rc.Tenant
	if tenant == "" || tenant == "all" {
		tenant = r.URL.Query().Get("tenant")
	}
	if tenant == "" {
		return errf(400, "tenant is required (use a tenant-scoped key or ?tenant=)")
	}
	if !rc.P.CanAccessTenant(tenant) {
		return errForbidden
	}
	if !s.Pipe.KnownTenant(tenant) {
		return errf(400, "unknown or inactive tenant")
	}
	format := firstNonEmpty(r.URL.Query().Get("format"), "json")
	st := r.URL.Query().Get("source_type")
	rd, done, err := bodyReader(r)
	if err != nil {
		return errf(400, "bad gzip body")
	}
	defer done()
	body, err := io.ReadAll(rd)
	if err != nil {
		if errors.Is(err, io.ErrUnexpectedEOF) {
			return errf(400, "truncated body")
		}
		return err
	}
	items, err := splitItems(body, format == "raw")
	if err != nil {
		return errf(400, "%v", err)
	}
	if len(items) > 100_000 {
		return errf(413, "max 100000 events per request")
	}
	now := time.Now().UTC()
	switch format {
	case "event":
		evs := make([]schema.Event, 0, len(items))
		for _, it := range items {
			var e schema.Event
			if err := json.Unmarshal(it, &e); err != nil {
				return errf(400, "invalid event: %v", err)
			}
			if st != "" && e.SourceType == "" {
				e.SourceType = st
			}
			evs = append(evs, e)
		}
		n, err := s.Pipe.SubmitEvents(tenant, evs)
		if err != nil {
			return err
		}
		writeJSON(w, 200, map[string]int{"accepted": n})
	default:
		raws := make([]schema.RawEvent, 0, len(items))
		for _, it := range items {
			re := schema.RawEvent{ReceivedAt: now, Input: "api", SourceType: st, SourceIP: clientIP(r, s.Cfg.TrustProxy)}
			if format == "raw" {
				re.Raw = string(it)
			} else {
				re.Raw, re.Format = string(it), "json"
			}
			raws = append(raws, re)
		}
		n, err := s.Pipe.SubmitRaw(tenant, "", raws)
		if err != nil {
			return err
		}
		writeJSON(w, 200, map[string]int{"accepted": n})
	}
	return nil
}

// splitItems accepts a JSON array, NDJSON, or (raw) plain lines.
func splitItems(b []byte, raw bool) ([][]byte, error) {
	t := strings.TrimSpace(string(b))
	if t == "" {
		return nil, errors.New("empty body")
	}
	if strings.HasPrefix(t, "[") {
		var arr []json.RawMessage
		if err := json.Unmarshal([]byte(t), &arr); err != nil {
			return nil, err
		}
		out := make([][]byte, 0, len(arr))
		for _, a := range arr {
			if raw {
				var s string
				if json.Unmarshal(a, &s) == nil {
					out = append(out, []byte(s))
					continue
				}
			}
			out = append(out, a)
		}
		return out, nil
	}
	var out [][]byte
	for _, line := range strings.Split(t, "\n") {
		line = strings.TrimSpace(line)
		if line != "" {
			out = append(out, []byte(line))
		}
	}
	return out, nil
}

// POST /api/v1/tenants/{tenant}/ingest/webhook/{source} — Zabbix media type, SaaS webhooks.
func (s *Server) ingestWebhook(w http.ResponseWriter, r *http.Request, rc *reqCtx) error {
	if rc.Tenant == "all" || !s.Pipe.KnownTenant(rc.Tenant) {
		return errf(400, "unknown or inactive tenant")
	}
	source := strings.ToLower(r.PathValue("source"))
	body, err := io.ReadAll(io.LimitReader(r.Body, 8<<20))
	if err != nil {
		return err
	}
	items, err := splitItems(body, false)
	if err != nil {
		return errf(400, "%v", err)
	}
	var evs []schema.Event
	var raws []schema.RawEvent
	for _, it := range items {
		if source == "zabbix" {
			var m map[string]any
			if err := json.Unmarshal(it, &m); err != nil {
				return errf(400, "invalid JSON")
			}
			evs = append(evs, zabbixWebhookEvent(m))
			continue
		}
		raws = append(raws, schema.RawEvent{ReceivedAt: time.Now().UTC(), Input: "webhook", Format: "json", SourceType: source, Raw: string(it)})
	}
	n := 0
	if len(evs) > 0 {
		k, err := s.Pipe.SubmitEvents(rc.Tenant, evs)
		if err != nil {
			return err
		}
		n += k
	}
	if len(raws) > 0 {
		k, err := s.Pipe.SubmitRaw(rc.Tenant, "", raws)
		if err != nil {
			return err
		}
		n += k
	}
	writeJSON(w, 200, map[string]int{"accepted": n})
	return nil
}

// zabbixWebhookEvent maps the Logged Zabbix media type payload (deploy/zabbix).
func zabbixWebhookEvent(m map[string]any) schema.Event {
	g := func(k string) string {
		v, _ := m[k].(string)
		if v == "" {
			if f, ok := m[k].(float64); ok {
				v = strconv.FormatFloat(f, 'f', -1, 64)
			}
		}
		if strings.HasPrefix(v, "{") && strings.HasSuffix(v, "}") { // unexpanded macro
			return ""
		}
		return v
	}
	sev := map[string]uint8{"not classified": 1, "information": 1, "warning": 2, "average": 3, "high": 4, "disaster": 5}[strings.ToLower(g("severity"))]
	if sev == 0 {
		sev = 2
	}
	ev := schema.Event{SourceType: "zabbix", Vendor: "Zabbix", Product: "Zabbix", Category: schema.CatMonitoring, Severity: sev,
		Host: g("host"), Signature: g("event_name"), SignatureID: g("event_id"), Message: firstNonEmpty(g("message"), g("event_name"))}
	if t, err := time.Parse("2006.01.02 15:04:05", g("event_date")+" "+g("event_time")); err == nil {
		ev.Timestamp = t.UTC()
	}
	if strings.EqualFold(g("event_value"), "0") || strings.EqualFold(g("status"), "resolved") {
		ev.Action, ev.Outcome, ev.Severity = "recovery", schema.OutcomeSuccess, schema.SevInfo
	} else {
		ev.Action, ev.Outcome = "problem", schema.OutcomeFailure
	}
	ev.SrcIP = g("host_ip")
	ev.SetAttr("event_tags", g("event_tags"))
	ev.SetAttr("trigger_id", g("trigger_id"))
	return ev
}

// ---------------------------------------------------------------------------
// connectors

func (s *Server) connectorTypes(w http.ResponseWriter, r *http.Request, rc *reqCtx) error {
	writeJSON(w, 200, map[string]any{"types": connectors.Specs()})
	return nil
}

func (s *Server) listConnectors(w http.ResponseWriter, r *http.Request, rc *reqCtx) error {
	cs, err := s.Meta.ListConnectors(r.Context(), rc.MS)
	if err != nil {
		return err
	}
	out := make([]meta.Connector, 0, len(cs))
	for _, c := range cs {
		out = append(out, c.Public())
	}
	writeJSON(w, 200, map[string]any{"connectors": out})
	return nil
}

type connectorBody struct {
	Type        *string            `json:"type"`
	Name        *string            `json:"name"`
	TenantID    *string            `json:"tenant_id"`
	Enabled     *bool              `json:"enabled"`
	Config      map[string]string  `json:"config"`
	Secrets     map[string]string  `json:"secrets"`
	TenantMap   *map[string]string `json:"tenant_map"`
	IntervalSec *int               `json:"interval_sec"`
	Reset       bool               `json:"reset_checkpoint"`
}

func (s *Server) applyConnector(r *http.Request, rc *reqCtx, c *meta.Connector, b connectorBody) error {
	spec, ok := connectors.Lookup(c.Type)
	if !ok {
		return errf(400, "unknown connector type")
	}
	if b.Name != nil {
		c.Name = *b.Name
	}
	if b.Enabled != nil {
		c.Enabled = *b.Enabled
	}
	if b.IntervalSec != nil {
		if *b.IntervalSec < 60 || *b.IntervalSec > 86400 {
			return errf(400, "interval must be 60-86400 seconds")
		}
		c.IntervalSec = *b.IntervalSec
	}
	if c.Config == nil {
		c.Config = map[string]string{}
	}
	secretFields := map[string]bool{}
	for _, f := range spec.Fields {
		if f.Secret {
			secretFields[f.Key] = true
		}
	}
	for k, v := range b.Config {
		if secretFields[k] {
			return errf(400, "%s is a secret; send it in 'secrets'", k)
		}
		c.Config[k] = v
	}
	if len(b.Secrets) > 0 {
		for k := range b.Secrets {
			if !secretFields[k] {
				return errf(400, "unknown secret %q", k)
			}
		}
		if err := s.Meta.SetConnectorSecrets(c, b.Secrets); err != nil {
			return err
		}
	}
	if b.TenantMap != nil {
		if c.TenantID != "" {
			return errf(400, "tenant_map applies to provider-level connectors only")
		}
		for org, t := range *b.TenantMap {
			if _, err := s.Meta.GetTenant(r.Context(), meta.AllScope, t); err != nil {
				return errf(400, "tenant_map[%s]: unknown tenant %q", org, t)
			}
		}
		c.TenantMap = *b.TenantMap
	}
	if b.Reset {
		c.Checkpoint = ""
	}
	have, _ := s.Meta.ConnectorSecrets(c)
	for _, f := range spec.Fields {
		if !f.Required {
			continue
		}
		if f.Secret && have[f.Key] == "" && s.Conns.Defaults[c.Type][f.Key] == "" {
			return errf(400, "%s is required", f.Label)
		}
		if !f.Secret && c.Config[f.Key] == "" && f.Default == "" {
			return errf(400, "%s is required", f.Label)
		}
	}
	return nil
}

func (s *Server) createConnector(w http.ResponseWriter, r *http.Request, rc *reqCtx) error {
	if !rc.P.IsProvider() {
		return errForbidden
	}
	var b connectorBody
	if err := decode(r, &b); err != nil {
		return err
	}
	if b.Type == nil {
		return errf(400, "type is required")
	}
	spec, ok := connectors.Lookup(*b.Type)
	if !ok {
		return errf(400, "unknown connector type %q", *b.Type)
	}
	c := &meta.Connector{Type: spec.Type, Name: spec.Name, Enabled: true, IntervalSec: spec.DefaultSec}
	if b.TenantID != nil && *b.TenantID != "" {
		if _, err := s.Meta.GetTenant(r.Context(), meta.AllScope, *b.TenantID); err != nil {
			return errf(400, "unknown tenant")
		}
		c.TenantID = *b.TenantID
	} else if !spec.MultiTenant {
		return errf(400, "%s connectors must belong to a tenant", spec.Name)
	}
	if err := s.applyConnector(r, rc, c, b); err != nil {
		return err
	}
	if err := s.Meta.PutConnector(r.Context(), c); err != nil {
		return err
	}
	s.Conns.RunNow(c.ID)
	s.audit(r, rc, c.TenantID, "create", "connector", c.ID, c.Type+" "+c.Name)
	writeJSON(w, 201, c.Public())
	return nil
}

func (s *Server) updateConnector(w http.ResponseWriter, r *http.Request, rc *reqCtx) error {
	if !rc.P.IsProvider() {
		return errForbidden
	}
	c, err := s.Meta.GetConnector(r.Context(), rc.MS, r.PathValue("id"))
	if err != nil {
		return err
	}
	var b connectorBody
	if err := decode(r, &b); err != nil {
		return err
	}
	b.Type, b.TenantID = nil, nil
	if err := s.applyConnector(r, rc, c, b); err != nil {
		return err
	}
	if err := s.Meta.PutConnector(r.Context(), c); err != nil {
		return err
	}
	s.audit(r, rc, c.TenantID, "update", "connector", c.ID, c.Name)
	writeJSON(w, 200, c.Public())
	return nil
}

func (s *Server) deleteConnector(w http.ResponseWriter, r *http.Request, rc *reqCtx) error {
	if !rc.P.IsProvider() {
		return errForbidden
	}
	if err := s.Meta.DeleteConnector(r.Context(), rc.MS, r.PathValue("id")); err != nil {
		return err
	}
	s.audit(r, rc, "", "delete", "connector", r.PathValue("id"), "")
	writeJSON(w, 200, map[string]string{"status": "deleted"})
	return nil
}

// POST /connectors/{id}/run — synchronous run for "Test connection".
func (s *Server) runConnector(w http.ResponseWriter, r *http.Request, rc *reqCtx) error {
	if !rc.P.IsProvider() {
		return errForbidden
	}
	c, err := s.Meta.GetConnector(r.Context(), rc.MS, r.PathValue("id"))
	if err != nil {
		return err
	}
	runErr := s.Conns.RunOnce(r.Context(), c)
	c, _ = s.Meta.GetConnector(r.Context(), rc.MS, c.ID)
	resp := map[string]any{"connector": c.Public(), "ok": runErr == nil}
	if runErr != nil {
		resp["error"] = runErr.Error()
	}
	writeJSON(w, 200, resp)
	return nil
}
