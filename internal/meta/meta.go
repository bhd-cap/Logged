package meta

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/bhd-cap/logged/internal/schema"
)

// Meta is the typed metadata API.
type Meta struct {
	Docs  DocStore
	crypt *Crypter
	mu    sync.Mutex
}

// New wraps a DocStore. secretKey encrypts connector/notification secrets.
func New(ds DocStore, secretKey string) *Meta {
	return &Meta{Docs: ds, crypt: NewCrypter(secretKey)}
}

// Close releases the backend.
func (m *Meta) Close() { m.Docs.Close() }

// ---------------------------------------------------------------------------
// Secrets

// Crypter encrypts small secrets with AES-256-GCM.
type Crypter struct{ aead cipher.AEAD }

// NewCrypter derives a key from a passphrase.
func NewCrypter(passphrase string) *Crypter {
	k := sha256.Sum256([]byte("logged-secrets-v1:" + passphrase))
	block, _ := aes.NewCipher(k[:])
	aead, _ := cipher.NewGCM(block)
	return &Crypter{aead: aead}
}

// Encrypt returns base64(nonce|ciphertext).
func (c *Crypter) Encrypt(plain []byte) string {
	nonce := make([]byte, c.aead.NonceSize())
	_, _ = rand.Read(nonce)
	return base64.StdEncoding.EncodeToString(c.aead.Seal(nonce, nonce, plain, nil))
}

// Decrypt reverses Encrypt.
func (c *Crypter) Decrypt(s string) ([]byte, error) {
	if s == "" {
		return nil, nil
	}
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return nil, err
	}
	ns := c.aead.NonceSize()
	if len(b) < ns {
		return nil, errors.New("meta: ciphertext too short")
	}
	return c.aead.Open(nil, b[:ns], b[ns:], nil)
}

// Crypter exposes the secret encrypter.
func (m *Meta) Crypter() *Crypter { return m.crypt }

// ---------------------------------------------------------------------------
// Tokens (API keys and collector tokens)

func randHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func hashSecret(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

// newToken returns "<kind>_<prefix>_<secret>", the prefix and the secret hash.
func newToken(kind string) (token, prefix, hash string) {
	prefix = randHex(4)
	secret := randHex(24)
	return kind + "_" + prefix + "_" + secret, prefix, hashSecret(secret)
}

func splitToken(tok, kind string) (prefix, secret string, ok bool) {
	parts := strings.Split(tok, "_")
	if len(parts) != 3 || parts[0] != kind || len(parts[1]) != 8 || len(parts[2]) != 48 {
		return "", "", false
	}
	return parts[1], parts[2], true
}

var slugRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{1,62}$`)

// ValidTenantID reports whether id is a valid tenant slug.
func ValidTenantID(id string) bool { return slugRe.MatchString(id) }

// Slugify turns a name into a tenant id candidate.
func Slugify(name string) string {
	var b strings.Builder
	dash := false
	for _, r := range strings.ToLower(name) {
		switch {
		case r >= 'a' && r <= 'z' || r >= '0' && r <= '9':
			b.WriteRune(r)
			dash = false
		case !dash && b.Len() > 0:
			b.WriteByte('-')
			dash = true
		}
	}
	s := strings.Trim(b.String(), "-")
	if len(s) > 40 {
		s = s[:40]
	}
	if len(s) < 2 {
		s = "tenant-" + randHex(3)
	}
	return s
}

// tenantOnly drops global (provider) rows from a tenant scope. Provider rows
// for users, API keys, connectors and notifications must never be visible to
// client users; rules and intel are deliberately shared.
func tenantOnly(sc Scope) Scope {
	if !sc.All {
		sc.IncludeGlobal = false
	}
	return sc
}

// ---------------------------------------------------------------------------
// Tenants

// PutTenant creates or updates a tenant.
func (m *Meta) PutTenant(ctx context.Context, t *Tenant) error {
	if !ValidTenantID(t.ID) {
		return fmt.Errorf("invalid tenant id %q (lowercase letters, digits, dashes)", t.ID)
	}
	now := time.Now().UTC()
	if t.CreatedAt.IsZero() {
		t.CreatedAt = now
	}
	t.UpdatedAt = now
	if t.Status == "" {
		t.Status = "active"
	}
	if t.DefaultRole == "" {
		t.DefaultRole = RoleTenantViewer
	}
	return m.Docs.Put(ctx, AllScope, KTenants, t.ID, t.ID, t)
}

// GetTenant loads one tenant.
func (m *Meta) GetTenant(ctx context.Context, sc Scope, id string) (*Tenant, error) {
	var t Tenant
	if err := m.Docs.Get(ctx, sc, KTenants, id, &t); err != nil {
		return nil, err
	}
	return &t, nil
}

// ListTenants returns tenants in scope ordered by name.
func (m *Meta) ListTenants(ctx context.Context, sc Scope) ([]Tenant, error) {
	var out []Tenant
	err := m.Docs.List(ctx, sc, KTenants, ListQuery{OrderBy: "name"}, &out)
	return out, err
}

// DeleteTenant removes a tenant record (event data is purged separately).
func (m *Meta) DeleteTenant(ctx context.Context, id string) error {
	return m.Docs.Delete(ctx, AllScope, KTenants, id)
}

// TenantByEntraTID finds the client tenant mapped to an Entra directory id.
func (m *Meta) TenantByEntraTID(ctx context.Context, tid string) (*Tenant, error) {
	ts, err := m.ListTenants(ctx, AllScope)
	if err != nil {
		return nil, err
	}
	for i := range ts {
		for _, x := range ts[i].EntraTenantIDs {
			if strings.EqualFold(x, tid) {
				return &ts[i], nil
			}
		}
	}
	return nil, ErrNotFound
}

// TenantRetention returns retention days per tenant (for ingest stamping).
func (m *Meta) TenantRetention(ctx context.Context) (map[string]int, error) {
	ts, err := m.ListTenants(ctx, AllScope)
	if err != nil {
		return nil, err
	}
	out := make(map[string]int, len(ts))
	for _, t := range ts {
		out[t.ID] = t.RetentionDays
	}
	return out, nil
}

// ---------------------------------------------------------------------------
// Users

// PutUser creates or updates a user.
func (m *Meta) PutUser(ctx context.Context, u *User) error {
	if u.ID == "" {
		u.ID = schema.NewID()
	}
	if u.CreatedAt.IsZero() {
		u.CreatedAt = time.Now().UTC()
	}
	u.Email = strings.ToLower(strings.TrimSpace(u.Email))
	if !ValidRoles[u.Role] {
		return fmt.Errorf("invalid role %q", u.Role)
	}
	if IsMSSPRole(u.Role) != (u.TenantID == "") {
		return errors.New("provider roles require an empty tenant; client roles require a tenant")
	}
	return m.Docs.Put(ctx, AllScope, KUsers, u.ID, u.TenantID, u)
}

// GetUser loads a user by id.
func (m *Meta) GetUser(ctx context.Context, sc Scope, id string) (*User, error) {
	var u User
	if err := m.Docs.Get(ctx, tenantOnly(sc), KUsers, id, &u); err != nil {
		return nil, err
	}
	return &u, nil
}

// UserByEmail finds a user by email (provider-wide lookup for sign-in).
func (m *Meta) UserByEmail(ctx context.Context, email string) (*User, error) {
	var out []User
	if err := m.Docs.List(ctx, AllScope, KUsers, ListQuery{Eq: map[string]any{"email": strings.ToLower(strings.TrimSpace(email))}, Limit: 1}, &out); err != nil {
		return nil, err
	}
	if len(out) == 0 {
		return nil, ErrNotFound
	}
	return &out[0], nil
}

// UserByInviteHash finds the user holding an invitation (hash of the token).
func (m *Meta) UserByInviteHash(ctx context.Context, hash string) (*User, error) {
	if hash == "" {
		return nil, ErrNotFound
	}
	var out []User
	if err := m.Docs.List(ctx, AllScope, KUsers, ListQuery{Eq: map[string]any{"invite_hash": hash}, Limit: 1}, &out); err != nil {
		return nil, err
	}
	if len(out) == 0 {
		return nil, ErrNotFound
	}
	return &out[0], nil
}

// UserByEntraOID finds a user by Entra object id.
// UserByIdpKey finds the user linked to a single sign-on identity.
func (m *Meta) UserByIdpKey(ctx context.Context, key string) (*User, error) {
	if key == "" {
		return nil, ErrNotFound
	}
	var out []User
	if err := m.Docs.List(ctx, AllScope, KUsers, ListQuery{Eq: map[string]any{"idp_key": key}, Limit: 1}, &out); err != nil {
		return nil, err
	}
	if len(out) == 0 {
		return nil, ErrNotFound
	}
	return &out[0], nil
}

func (m *Meta) UserByEntraOID(ctx context.Context, oid string) (*User, error) {
	var out []User
	if err := m.Docs.List(ctx, AllScope, KUsers, ListQuery{Eq: map[string]any{"entra_oid": oid}, Limit: 1}, &out); err != nil {
		return nil, err
	}
	if len(out) == 0 {
		return nil, ErrNotFound
	}
	return &out[0], nil
}

// ListUsers lists users in scope.
func (m *Meta) ListUsers(ctx context.Context, sc Scope) ([]User, error) {
	var out []User
	err := m.Docs.List(ctx, tenantOnly(sc), KUsers, ListQuery{OrderBy: "email"}, &out)
	return out, err
}

// DeleteUser removes a user.
func (m *Meta) DeleteUser(ctx context.Context, sc Scope, id string) error {
	return m.Docs.Delete(ctx, tenantOnly(sc), KUsers, id)
}

// ---------------------------------------------------------------------------
// API keys

// CreateAPIKey issues a key; the plaintext is returned once.
func (m *Meta) CreateAPIKey(ctx context.Context, tenantID, name string, scopes []string, createdBy string, ttl time.Duration) (string, *APIKey, error) {
	tok, prefix, hash := newToken("lgd")
	k := &APIKey{ID: schema.NewID(), TenantID: tenantID, Name: name, Prefix: prefix, Hash: hash, Scopes: scopes,
		CreatedBy: createdBy, CreatedAt: time.Now().UTC()}
	if ttl > 0 {
		k.ExpiresAt = k.CreatedAt.Add(ttl)
	}
	if err := m.Docs.Put(ctx, AllScope, KAPIKeys, k.ID, tenantID, k); err != nil {
		return "", nil, err
	}
	return tok, k, nil
}

// VerifyAPIKey validates a plaintext key.
func (m *Meta) VerifyAPIKey(ctx context.Context, tok string) (*APIKey, error) {
	prefix, secret, ok := splitToken(tok, "lgd")
	if !ok {
		return nil, ErrNotFound
	}
	var out []APIKey
	if err := m.Docs.List(ctx, AllScope, KAPIKeys, ListQuery{Eq: map[string]any{"prefix": prefix}, Limit: 5}, &out); err != nil {
		return nil, err
	}
	want := hashSecret(secret)
	for i := range out {
		k := &out[i]
		if subtle.ConstantTimeCompare([]byte(k.Hash), []byte(want)) == 1 {
			if k.Disabled || (!k.ExpiresAt.IsZero() && time.Now().After(k.ExpiresAt)) {
				return nil, ErrNotFound
			}
			return k, nil
		}
	}
	return nil, ErrNotFound
}

// TouchAPIKey records last use (best effort, at most once a minute).
func (m *Meta) TouchAPIKey(ctx context.Context, k *APIKey) {
	if time.Since(k.LastUsed) < time.Minute {
		return
	}
	k.LastUsed = time.Now().UTC()
	_ = m.Docs.Put(ctx, AllScope, KAPIKeys, k.ID, k.TenantID, k)
}

// ListAPIKeys lists keys in scope.
func (m *Meta) ListAPIKeys(ctx context.Context, sc Scope) ([]APIKey, error) {
	var out []APIKey
	err := m.Docs.List(ctx, tenantOnly(sc), KAPIKeys, ListQuery{Desc: true}, &out)
	return out, err
}

// DeleteAPIKey revokes a key.
func (m *Meta) DeleteAPIKey(ctx context.Context, sc Scope, id string) error {
	return m.Docs.Delete(ctx, tenantOnly(sc), KAPIKeys, id)
}

// ---------------------------------------------------------------------------
// Collectors

// CreateCollector registers a collector and returns its token once.
func (m *Meta) CreateCollector(ctx context.Context, tenantID, name, site string) (string, *Collector, error) {
	tok, prefix, hash := newToken("lgc")
	c := &Collector{ID: schema.NewID(), TenantID: tenantID, Name: name, Site: site, TokenPrefix: prefix, TokenHash: hash, CreatedAt: time.Now().UTC()}
	if err := m.Docs.Put(ctx, AllScope, KCollectors, c.ID, tenantID, c); err != nil {
		return "", nil, err
	}
	return tok, c, nil
}

// RotateCollectorToken issues a new token for an existing collector.
func (m *Meta) RotateCollectorToken(ctx context.Context, sc Scope, id string) (string, *Collector, error) {
	c, err := m.GetCollector(ctx, sc, id)
	if err != nil {
		return "", nil, err
	}
	tok, prefix, hash := newToken("lgc")
	c.TokenPrefix, c.TokenHash = prefix, hash
	return tok, c, m.PutCollector(ctx, c)
}

// VerifyCollectorToken authenticates a collector.
func (m *Meta) VerifyCollectorToken(ctx context.Context, tok string) (*Collector, error) {
	prefix, secret, ok := splitToken(tok, "lgc")
	if !ok {
		return nil, ErrNotFound
	}
	var out []Collector
	if err := m.Docs.List(ctx, AllScope, KCollectors, ListQuery{Eq: map[string]any{"token_prefix": prefix}, Limit: 5}, &out); err != nil {
		return nil, err
	}
	want := hashSecret(secret)
	for i := range out {
		if subtle.ConstantTimeCompare([]byte(out[i].TokenHash), []byte(want)) == 1 {
			return &out[i], nil
		}
	}
	return nil, ErrNotFound
}

// PutCollector saves a collector.
func (m *Meta) PutCollector(ctx context.Context, c *Collector) error {
	return m.Docs.Put(ctx, AllScope, KCollectors, c.ID, c.TenantID, c)
}

// GetCollector loads a collector.
func (m *Meta) GetCollector(ctx context.Context, sc Scope, id string) (*Collector, error) {
	var c Collector
	if err := m.Docs.Get(ctx, tenantOnly(sc), KCollectors, id, &c); err != nil {
		return nil, err
	}
	return &c, nil
}

// ListCollectors lists collectors in scope.
func (m *Meta) ListCollectors(ctx context.Context, sc Scope) ([]Collector, error) {
	var out []Collector
	err := m.Docs.List(ctx, tenantOnly(sc), KCollectors, ListQuery{OrderBy: "last_seen", Desc: true}, &out)
	return out, err
}

// DeleteCollector removes a collector.
func (m *Meta) DeleteCollector(ctx context.Context, sc Scope, id string) error {
	return m.Docs.Delete(ctx, sc, KCollectors, id)
}

// ---------------------------------------------------------------------------
// Connectors

// PutConnector saves a connector.
func (m *Meta) PutConnector(ctx context.Context, c *Connector) error {
	if c.ID == "" {
		c.ID = schema.NewID()
	}
	if c.CreatedAt.IsZero() {
		c.CreatedAt = time.Now().UTC()
	}
	if c.IntervalSec <= 0 {
		c.IntervalSec = 300
	}
	return m.Docs.Put(ctx, AllScope, KConnectors, c.ID, c.TenantID, c)
}

// SetConnectorSecrets encrypts and stores secrets (merging with existing ones; empty values delete).
func (m *Meta) SetConnectorSecrets(c *Connector, secrets map[string]string) error {
	cur, err := m.ConnectorSecrets(c)
	if err != nil {
		cur = map[string]string{}
	}
	for k, v := range secrets {
		if v == "" {
			delete(cur, k)
		} else {
			cur[k] = v
		}
	}
	b, _ := json.Marshal(cur)
	c.SecretsEnc = m.crypt.Encrypt(b)
	c.SecretKeys = c.SecretKeys[:0]
	for k := range cur {
		c.SecretKeys = append(c.SecretKeys, k)
	}
	return nil
}

// ConnectorSecrets decrypts a connector's secrets.
func (m *Meta) ConnectorSecrets(c *Connector) (map[string]string, error) {
	out := map[string]string{}
	b, err := m.crypt.Decrypt(c.SecretsEnc)
	if err != nil || len(b) == 0 {
		return out, err
	}
	return out, json.Unmarshal(b, &out)
}

// GetConnector loads a connector.
func (m *Meta) GetConnector(ctx context.Context, sc Scope, id string) (*Connector, error) {
	var c Connector
	if err := m.Docs.Get(ctx, tenantOnly(sc), KConnectors, id, &c); err != nil {
		return nil, err
	}
	return &c, nil
}

// ListConnectors lists connectors in scope.
func (m *Meta) ListConnectors(ctx context.Context, sc Scope) ([]Connector, error) {
	var out []Connector
	err := m.Docs.List(ctx, tenantOnly(sc), KConnectors, ListQuery{OrderBy: "type"}, &out)
	return out, err
}

// DeleteConnector removes a connector.
func (m *Meta) DeleteConnector(ctx context.Context, sc Scope, id string) error {
	return m.Docs.Delete(ctx, tenantOnly(sc), KConnectors, id)
}

// ---------------------------------------------------------------------------
// Rules

// PutRule saves a rule.
func (m *Meta) PutRule(ctx context.Context, r *Rule) error {
	now := time.Now().UTC()
	if r.CreatedAt.IsZero() {
		r.CreatedAt = now
	}
	r.UpdatedAt = now
	return m.Docs.Put(ctx, AllScope, KRules, r.ID, r.TenantID, r)
}

// GetRule loads a rule.
func (m *Meta) GetRule(ctx context.Context, sc Scope, id string) (*Rule, error) {
	var r Rule
	if err := m.Docs.Get(ctx, sc, KRules, id, &r); err != nil {
		return nil, err
	}
	return &r, nil
}

// ListRules lists rules in scope (global rules included when the scope allows).
func (m *Meta) ListRules(ctx context.Context, sc Scope) ([]Rule, error) {
	var out []Rule
	err := m.Docs.List(ctx, sc, KRules, ListQuery{OrderBy: "name"}, &out)
	return out, err
}

// DeleteRule removes a rule.
func (m *Meta) DeleteRule(ctx context.Context, sc Scope, id string) error {
	return m.Docs.Delete(ctx, sc, KRules, id)
}

// ---------------------------------------------------------------------------
// Alerts

// AlertFilter filters alert lists.
type AlertFilter struct {
	Status     []string
	MinSev     uint8
	RuleID     string
	IncidentID string
	From, To   time.Time
	Limit      int
	Offset     int
}

// PutAlert saves an alert.
func (m *Meta) PutAlert(ctx context.Context, a *Alert) error {
	if a.ID == "" {
		a.ID = schema.NewID()
	}
	now := time.Now().UTC()
	if a.CreatedAt.IsZero() {
		a.CreatedAt = now
	}
	a.UpdatedAt = now
	if a.Status == "" {
		a.Status = AlertNew
	}
	return m.Docs.Put(ctx, AllScope, KAlerts, a.ID, a.TenantID, a)
}

// GetAlert loads an alert.
func (m *Meta) GetAlert(ctx context.Context, sc Scope, id string) (*Alert, error) {
	var a Alert
	if err := m.Docs.Get(ctx, sc, KAlerts, id, &a); err != nil {
		return nil, err
	}
	return &a, nil
}

func (f AlertFilter) query() ListQuery {
	q := ListQuery{OrderBy: "ts", Desc: true, Limit: f.Limit, Offset: f.Offset, TimeCol: "ts", From: f.From, To: f.To, Eq: map[string]any{}}
	if len(f.Status) > 0 {
		vs := make([]any, len(f.Status))
		for i, s := range f.Status {
			vs[i] = s
		}
		q.In = map[string][]any{"status": vs}
	}
	if f.MinSev > 1 {
		var vs []any
		for s := int64(f.MinSev); s <= 5; s++ {
			vs = append(vs, s)
		}
		if q.In == nil {
			q.In = map[string][]any{}
		}
		q.In["severity"] = vs
	}
	if f.RuleID != "" {
		q.Eq["rule_id"] = f.RuleID
	}
	if f.IncidentID != "" {
		q.Eq["incident_id"] = f.IncidentID
	}
	if q.Limit <= 0 {
		q.Limit = 200
	}
	return q
}

// ListAlerts lists alerts newest first.
func (m *Meta) ListAlerts(ctx context.Context, sc Scope, f AlertFilter) ([]Alert, error) {
	var out []Alert
	err := m.Docs.List(ctx, sc, KAlerts, f.query(), &out)
	return out, err
}

// CountAlerts counts alerts matching a filter.
func (m *Meta) CountAlerts(ctx context.Context, sc Scope, f AlertFilter) (int, error) {
	return m.Docs.Count(ctx, sc, KAlerts, f.query())
}

// FindAlertByDedup returns an open alert with the dedup key seen after since.
func (m *Meta) FindAlertByDedup(ctx context.Context, tenantID, key string, since time.Time) (*Alert, error) {
	var out []Alert
	err := m.Docs.List(ctx, Scope{Tenants: []string{tenantID}}, KAlerts, ListQuery{Eq: map[string]any{"dedup_key": key},
		In: map[string][]any{"status": {AlertNew, AlertAcknowledged, AlertInProgress}}, TimeCol: "ts", From: since, OrderBy: "ts", Desc: true, Limit: 1}, &out)
	if err != nil {
		return nil, err
	}
	if len(out) == 0 {
		return nil, ErrNotFound
	}
	return &out[0], nil
}

// ---------------------------------------------------------------------------
// Incidents

// IncidentFilter filters incident lists.
type IncidentFilter struct {
	Status   []string
	MinSev   uint8
	From, To time.Time
	Limit    int
	Offset   int
}

func (f IncidentFilter) query() ListQuery {
	q := ListQuery{OrderBy: "ts", Desc: true, Limit: f.Limit, Offset: f.Offset, TimeCol: "ts", From: f.From, To: f.To}
	if len(f.Status) > 0 {
		vs := make([]any, len(f.Status))
		for i, s := range f.Status {
			vs[i] = s
		}
		q.In = map[string][]any{"status": vs}
	}
	if f.MinSev > 1 {
		var vs []any
		for s := int64(f.MinSev); s <= 5; s++ {
			vs = append(vs, s)
		}
		if q.In == nil {
			q.In = map[string][]any{}
		}
		q.In["severity"] = vs
	}
	if q.Limit <= 0 {
		q.Limit = 200
	}
	return q
}

// PutIncident saves an incident (assigning a per-tenant number on create).
func (m *Meta) PutIncident(ctx context.Context, in *Incident) error {
	now := time.Now().UTC()
	if in.ID == "" {
		in.ID = schema.NewID()
	}
	if in.CreatedAt.IsZero() {
		in.CreatedAt = now
	}
	if in.Number == 0 {
		n, err := m.nextCounter(ctx, "incident:"+in.TenantID)
		if err != nil {
			return err
		}
		in.Number = n
	}
	in.UpdatedAt = now
	if in.Status == "" {
		in.Status = IncidentOpen
	}
	return m.Docs.Put(ctx, AllScope, KIncidents, in.ID, in.TenantID, in)
}

// GetIncident loads an incident.
func (m *Meta) GetIncident(ctx context.Context, sc Scope, id string) (*Incident, error) {
	var in Incident
	if err := m.Docs.Get(ctx, sc, KIncidents, id, &in); err != nil {
		return nil, err
	}
	return &in, nil
}

// ListIncidents lists incidents by last activity.
func (m *Meta) ListIncidents(ctx context.Context, sc Scope, f IncidentFilter) ([]Incident, error) {
	var out []Incident
	err := m.Docs.List(ctx, sc, KIncidents, f.query(), &out)
	return out, err
}

// CountIncidents counts incidents matching a filter.
func (m *Meta) CountIncidents(ctx context.Context, sc Scope, f IncidentFilter) (int, error) {
	return m.Docs.Count(ctx, sc, KIncidents, f.query())
}

type counter struct {
	N int `json:"n"`
}

func (m *Meta) nextCounter(ctx context.Context, key string) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var c counter
	id := "counter:" + key
	if err := m.Docs.Get(ctx, AllScope, KSettings, id, &c); err != nil && !errors.Is(err, ErrNotFound) {
		return 0, err
	}
	c.N++
	return c.N, m.Docs.Put(ctx, AllScope, KSettings, id, "", &c)
}

// ---------------------------------------------------------------------------
// Audit

// Audit records an entry (errors are returned but callers usually ignore them).
func (m *Meta) Audit(ctx context.Context, e AuditEntry) error {
	e.ID = schema.NewID()
	if e.At.IsZero() {
		e.At = time.Now().UTC()
	}
	return m.Docs.Put(ctx, AllScope, KAudit, e.ID, e.TenantID, &e)
}

// ListAudit returns recent audit entries.
func (m *Meta) ListAudit(ctx context.Context, sc Scope, from time.Time, limit int) ([]AuditEntry, error) {
	if limit <= 0 || limit > 1000 {
		limit = 200
	}
	var out []AuditEntry
	err := m.Docs.List(ctx, sc, KAudit, ListQuery{TimeCol: "ts", From: from, OrderBy: "ts", Desc: true, Limit: limit}, &out)
	return out, err
}

// ---------------------------------------------------------------------------
// Threat intel

// PutIndicator saves an IOC (id derived from tenant+type+value so re-imports upsert).
func (m *Meta) PutIndicator(ctx context.Context, i *Indicator) error {
	i.Value = strings.TrimSpace(i.Value)
	i.Type = strings.ToLower(i.Type)
	if i.ID == "" {
		i.ID = hashSecret(i.TenantID + "|" + i.Type + "|" + strings.ToLower(i.Value))[:32]
	}
	if i.CreatedAt.IsZero() {
		i.CreatedAt = time.Now().UTC()
	}
	return m.Docs.Put(ctx, AllScope, KIntel, i.ID, i.TenantID, i)
}

// ListIndicators lists IOCs.
func (m *Meta) ListIndicators(ctx context.Context, sc Scope, limit int) ([]Indicator, error) {
	var out []Indicator
	err := m.Docs.List(ctx, sc, KIntel, ListQuery{Desc: true, Limit: limit}, &out)
	return out, err
}

// DeleteIndicator removes an IOC.
func (m *Meta) DeleteIndicator(ctx context.Context, sc Scope, id string) error {
	return m.Docs.Delete(ctx, sc, KIntel, id)
}

// ---------------------------------------------------------------------------
// Notifications

// PutNotification saves a channel; url/secret are encrypted when non-empty.
func (m *Meta) PutNotification(ctx context.Context, n *Notification, url, secret string) error {
	if n.ID == "" {
		n.ID = schema.NewID()
	}
	if n.CreatedAt.IsZero() {
		n.CreatedAt = time.Now().UTC()
	}
	if url != "" {
		n.URLEnc = m.crypt.Encrypt([]byte(url))
		n.URLHint = urlHint(url)
	}
	if secret != "" {
		n.SecretEnc = m.crypt.Encrypt([]byte(secret))
	}
	return m.Docs.Put(ctx, AllScope, KNotifications, n.ID, n.TenantID, n)
}

func urlHint(u string) string {
	if i := strings.Index(u, "://"); i >= 0 {
		rest := u[i+3:]
		if j := strings.IndexByte(rest, '/'); j >= 0 {
			rest = rest[:j]
		}
		return u[:i+3] + rest + "/…"
	}
	return "…"
}

// NotificationSecrets decrypts the URL and signing secret.
func (m *Meta) NotificationSecrets(n *Notification) (url, secret string) {
	if b, err := m.crypt.Decrypt(n.URLEnc); err == nil {
		url = string(b)
	}
	if b, err := m.crypt.Decrypt(n.SecretEnc); err == nil {
		secret = string(b)
	}
	return
}

// ListNotifications lists channels.
func (m *Meta) ListNotifications(ctx context.Context, sc Scope) ([]Notification, error) {
	var out []Notification
	err := m.Docs.List(ctx, tenantOnly(sc), KNotifications, ListQuery{}, &out)
	return out, err
}

// GetNotification loads a channel.
func (m *Meta) GetNotification(ctx context.Context, sc Scope, id string) (*Notification, error) {
	var n Notification
	if err := m.Docs.Get(ctx, tenantOnly(sc), KNotifications, id, &n); err != nil {
		return nil, err
	}
	return &n, nil
}

// DeleteNotification removes a channel.
func (m *Meta) DeleteNotification(ctx context.Context, sc Scope, id string) error {
	return m.Docs.Delete(ctx, tenantOnly(sc), KNotifications, id)
}

// ---------------------------------------------------------------------------
// Saved searches

// PutSavedSearch saves a query.
func (m *Meta) PutSavedSearch(ctx context.Context, s *SavedSearch) error {
	if s.ID == "" {
		s.ID = schema.NewID()
	}
	if s.CreatedAt.IsZero() {
		s.CreatedAt = time.Now().UTC()
	}
	return m.Docs.Put(ctx, AllScope, KSavedSearches, s.ID, s.TenantID, s)
}

// ListSavedSearches lists saved searches visible to a user.
func (m *Meta) ListSavedSearches(ctx context.Context, sc Scope, userID string) ([]SavedSearch, error) {
	var all []SavedSearch
	if err := m.Docs.List(ctx, sc, KSavedSearches, ListQuery{Desc: true, Limit: 500}, &all); err != nil {
		return nil, err
	}
	var out []SavedSearch
	for _, s := range all {
		if s.Shared || s.UserID == userID {
			out = append(out, s)
		}
	}
	return out, nil
}

// DeleteSavedSearch removes a saved search.
func (m *Meta) DeleteSavedSearch(ctx context.Context, sc Scope, id string) error {
	return m.Docs.Delete(ctx, sc, KSavedSearches, id)
}

// ---------------------------------------------------------------------------
// Vulnerabilities

// UpsertVulnerability merges a finding keyed by tenant + asset + CVE/title + port.
func (m *Meta) UpsertVulnerability(ctx context.Context, v *Vulnerability) error {
	v.ID = hashSecret(vulnKey(v))[:32]
	now := time.Now().UTC()
	var cur Vulnerability
	if err := m.Docs.Get(ctx, AllScope, KVulns, v.ID, &cur); err == nil {
		v.FirstSeen = cur.FirstSeen
		if v.Status == "" {
			v.Status = cur.Status
		}
	}
	if v.FirstSeen.IsZero() {
		v.FirstSeen = now
	}
	if v.LastSeen.IsZero() {
		v.LastSeen = now
	}
	if v.Status == "" {
		v.Status = "open"
	}
	return m.Docs.Put(ctx, AllScope, KVulns, v.ID, v.TenantID, v)
}

// ListVulnerabilities lists findings by severity.
func (m *Meta) ListVulnerabilities(ctx context.Context, sc Scope, status string, limit int) ([]Vulnerability, error) {
	q := ListQuery{OrderBy: "severity", Desc: true, Limit: limit}
	if status != "" {
		q.Eq = map[string]any{"status": status}
	}
	var out []Vulnerability
	err := m.Docs.List(ctx, sc, KVulns, q, &out)
	return out, err
}

// ---------------------------------------------------------------------------
// Settings (platform-wide documents)

// GetSetting loads a global settings document.
func (m *Meta) GetSetting(ctx context.Context, key string, out any) error {
	return m.Docs.Get(ctx, AllScope, KSettings, "setting:"+key, out)
}

// PutSetting stores a global settings document.
func (m *Meta) PutSetting(ctx context.Context, key string, v any) error {
	return m.Docs.Put(ctx, AllScope, KSettings, "setting:"+key, "", v)
}

// vulnKey identifies a finding. Scanner findings key on the check (titles can
// carry variable detail); imports keep the original title-based key.
func vulnKey(v *Vulnerability) string {
	if v.Check != "" {
		return strings.ToLower(strings.Join([]string{v.TenantID, v.AssetIP, v.Check, v.CVE, fmt.Sprint(v.Port), v.Proto}, "|"))
	}
	return strings.ToLower(strings.Join([]string{v.TenantID, v.AssetIP, v.AssetHost, v.CVE, v.Title, fmt.Sprint(v.Port)}, "|"))
}

// UpsertScanFinding stores a finding seen by a scan. It returns true when the
// finding is new or was previously marked fixed (it has come back). An
// accepted risk stays accepted.
func (m *Meta) UpsertScanFinding(ctx context.Context, v *Vulnerability) (bool, error) {
	v.ID = hashSecret(vulnKey(v))[:32]
	now := time.Now().UTC()
	fresh := true
	var cur Vulnerability
	if err := m.Docs.Get(ctx, AllScope, KVulns, v.ID, &cur); err == nil {
		v.FirstSeen, v.Note = cur.FirstSeen, cur.Note
		switch cur.Status {
		case "accepted":
			v.Status, fresh = "accepted", false
		case "fixed":
			v.Status = "open"
		default:
			v.Status, fresh = "open", false
		}
	} else {
		v.Status = "open"
	}
	if v.LastSeen.IsZero() {
		v.LastSeen = now
	}
	if v.FirstSeen.IsZero() || v.FirstSeen.After(v.LastSeen) {
		v.FirstSeen = v.LastSeen // first seen by the scan that found it, not when it was processed
	}
	v.FixedAt = time.Time{}
	return fresh, m.Docs.Put(ctx, AllScope, KVulns, v.ID, v.TenantID, v)
}

// GetVulnerability fetches one finding.
func (m *Meta) GetVulnerability(ctx context.Context, sc Scope, id string) (*Vulnerability, error) {
	var v Vulnerability
	if err := m.Docs.Get(ctx, sc, KVulns, id, &v); err != nil {
		return nil, err
	}
	return &v, nil
}

// PutVulnerability writes a finding as-is (status changes).
func (m *Meta) PutVulnerability(ctx context.Context, v *Vulnerability) error {
	return m.Docs.Put(ctx, AllScope, KVulns, v.ID, v.TenantID, v)
}

// PutScan stores a scan run.
func (m *Meta) PutScan(ctx context.Context, r *ScanRun) error {
	return m.Docs.Put(ctx, AllScope, KScans, r.ID, r.TenantID, r)
}

// GetScan fetches a scan run.
func (m *Meta) GetScan(ctx context.Context, sc Scope, id string) (*ScanRun, error) {
	var r ScanRun
	if err := m.Docs.Get(ctx, sc, KScans, id, &r); err != nil {
		return nil, err
	}
	return &r, nil
}

// ListScans lists scan runs, newest first.
func (m *Meta) ListScans(ctx context.Context, sc Scope, collectorID string, limit int) ([]ScanRun, error) {
	q := ListQuery{OrderBy: "ts", Desc: true, Limit: limit}
	if collectorID != "" {
		q.Eq = map[string]any{"collector_id": collectorID}
	}
	var out []ScanRun
	err := m.Docs.List(ctx, sc, KScans, q, &out)
	return out, err
}

// AssetID is the stable id of a scanned host.
func AssetID(tenant, ip string) string { return hashSecret(strings.ToLower(tenant + "|" + ip))[:32] }

// GetAsset fetches a scanned host by id.
func (m *Meta) GetAsset(ctx context.Context, sc Scope, id string) (*Asset, error) {
	var a Asset
	if err := m.Docs.Get(ctx, sc, KAssets, id, &a); err != nil {
		return nil, err
	}
	return &a, nil
}

// PutAsset stores a scanned host.
func (m *Meta) PutAsset(ctx context.Context, a *Asset) error {
	a.ID = AssetID(a.TenantID, a.IP)
	return m.Docs.Put(ctx, AllScope, KAssets, a.ID, a.TenantID, a)
}

// ListAssets lists scanned hosts, most recently seen first.
func (m *Meta) ListAssets(ctx context.Context, sc Scope, limit int) ([]Asset, error) {
	var out []Asset
	err := m.Docs.List(ctx, sc, KAssets, ListQuery{OrderBy: "ts", Desc: true, Limit: limit}, &out)
	return out, err
}

// ---------------------------------------------------------------------------
// Directory accounts

// IdentityID keys an account by client, directory and account.
func IdentityID(tenant, source, directory, key string) string {
	return hashSecret(strings.ToLower(tenant + "|" + source + "|" + directory + "|" + key))[:32]
}

// IdentityFilter narrows ListIdentities.
type IdentityFilter struct {
	Source     string
	Directory  string
	Privileged bool
	Limit      int
}

// ListIdentities lists directory accounts.
func (m *Meta) ListIdentities(ctx context.Context, sc Scope, f IdentityFilter) ([]Identity, error) {
	q := ListQuery{Eq: map[string]any{}, OrderBy: "upn", Limit: f.Limit}
	if f.Source != "" {
		q.Eq["source"] = f.Source
	}
	if f.Directory != "" {
		q.Eq["directory"] = f.Directory
	}
	if f.Privileged {
		q.Eq["privileged"] = true
	}
	var out []Identity
	err := m.Docs.List(ctx, sc, KIdentities, q, &out)
	return out, err
}

// SyncIdentities replaces one directory's accounts for a client: accounts
// in the list are upserted, accounts no longer listed are removed. It
// returns how many were added, updated and removed.
func (m *Meta) SyncIdentities(ctx context.Context, tenant, source, directory string, accounts []Identity) (added, updated, removed int, err error) {
	sc := Scope{Tenants: []string{tenant}}
	old, err := m.ListIdentities(ctx, sc, IdentityFilter{Source: source, Directory: directory})
	if err != nil {
		return 0, 0, 0, err
	}
	have := map[string]bool{}
	for _, o := range old {
		have[o.ID] = true
	}
	now := time.Now().UTC()
	keep := map[string]bool{}
	for i := range accounts {
		a := accounts[i]
		key := firstNonEmpty(a.ExternalID, a.UPN, a.SAM)
		if key == "" {
			continue
		}
		a.TenantID, a.Source, a.Directory, a.SyncedAt = tenant, source, directory, now
		a.ID = IdentityID(tenant, source, directory, key)
		if len(a.Groups) > 50 {
			a.Groups = a.Groups[:50]
		}
		if err := m.Docs.Put(ctx, AllScope, KIdentities, a.ID, tenant, &a); err != nil {
			return added, updated, removed, err
		}
		keep[a.ID] = true
		if have[a.ID] {
			updated++
		} else {
			added++
		}
	}
	for _, o := range old {
		if !keep[o.ID] {
			if err := m.Docs.Delete(ctx, sc, KIdentities, o.ID); err == nil {
				removed++
			}
		}
	}
	return added, updated, removed, nil
}

func firstNonEmpty(v ...string) string {
	for _, s := range v {
		if s != "" {
			return s
		}
	}
	return ""
}

// ---------------------------------------------------------------------------
// Allowlist

// AllowID is the id of a client's entry for a value (one per value).
func AllowID(tenant, value string) string { return hashSecret("allow|" + tenant + "|" + value)[:32] }

// PutAllowEntry saves an allowlist entry.
func (m *Meta) PutAllowEntry(ctx context.Context, e *AllowEntry) error {
	if e.ID == "" {
		e.ID = AllowID(e.TenantID, e.Value)
	}
	now := time.Now().UTC()
	if e.CreatedAt.IsZero() {
		e.CreatedAt = now
	}
	e.UpdatedAt = now
	return m.Docs.Put(ctx, AllScope, KAllowlist, e.ID, e.TenantID, e)
}

// GetAllowEntry loads one entry.
func (m *Meta) GetAllowEntry(ctx context.Context, sc Scope, id string) (*AllowEntry, error) {
	var e AllowEntry
	if err := m.Docs.Get(ctx, sc, KAllowlist, id, &e); err != nil {
		return nil, err
	}
	return &e, nil
}

// ListAllowEntries lists entries in scope (with IncludeGlobal, also the ones
// for every client).
func (m *Meta) ListAllowEntries(ctx context.Context, sc Scope) ([]AllowEntry, error) {
	var out []AllowEntry
	err := m.Docs.List(ctx, sc, KAllowlist, ListQuery{OrderBy: "value"}, &out)
	return out, err
}

// DeleteAllowEntry removes an entry.
func (m *Meta) DeleteAllowEntry(ctx context.Context, sc Scope, id string) error {
	return m.Docs.Delete(ctx, sc, KAllowlist, id)
}

// AddAllowHits adds suppressed-detection counts to an entry, without
// changing when it was last edited.
func (m *Meta) AddAllowHits(ctx context.Context, id string, n int64, last time.Time) error {
	var e AllowEntry
	if err := m.Docs.Get(ctx, AllScope, KAllowlist, id, &e); err != nil {
		return err
	}
	e.Hits += n
	if last.After(e.LastHit) {
		e.LastHit = last
	}
	return m.Docs.Put(ctx, AllScope, KAllowlist, e.ID, e.TenantID, &e)
}
