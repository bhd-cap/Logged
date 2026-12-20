// Package meta stores configuration and case-management data (tenants,
// users, API keys, collectors, connectors, rules, alerts, incidents, audit,
// threat intel, notification channels, saved searches, vulnerabilities).
//
// Storage is a small document store (one table per kind: indexed columns +
// JSONB document) with two implementations: Postgres (production, with
// Row-Level Security) and memory (demo/tests).
package meta

import (
	"github.com/bhd-cap/logged/internal/scanner"
	"time"

	"github.com/bhd-cap/logged/internal/schema"
)

// Roles.
const (
	RoleMSSPAdmin     = "mssp_admin"
	RoleMSSPAnalyst   = "mssp_analyst"
	RoleMSSPViewer    = "mssp_viewer"
	RoleTenantAdmin   = "tenant_admin"
	RoleTenantAnalyst = "tenant_analyst"
	RoleTenantViewer  = "tenant_viewer"
)

// ValidRoles lists all roles.
var ValidRoles = map[string]bool{RoleMSSPAdmin: true, RoleMSSPAnalyst: true, RoleMSSPViewer: true,
	RoleTenantAdmin: true, RoleTenantAnalyst: true, RoleTenantViewer: true}

// IsMSSPRole reports whether a role belongs to provider staff.
func IsMSSPRole(r string) bool {
	return r == RoleMSSPAdmin || r == RoleMSSPAnalyst || r == RoleMSSPViewer
}

// Tenant is a client of the MSSP.
type Tenant struct {
	ID             string            `json:"id"`
	Name           string            `json:"name"`
	Status         string            `json:"status"` // active, suspended
	Tier           string            `json:"tier,omitempty"`
	RetentionDays  int               `json:"retention_days"`
	EntraTenantIDs []string          `json:"entra_tenant_ids,omitempty"` // client directories allowed to sign in
	EmailDomains   []string          `json:"email_domains,omitempty"`
	Networks       []string          `json:"networks,omitempty"` // owned public/private ranges (CIDR) — "inside" for direction
	AllowJIT       bool              `json:"allow_jit"`          // auto-provision users from the client's directory
	DefaultRole    string            `json:"default_role"`       // role for JIT users without an app role
	ExternalRefs   map[string]string `json:"external_refs,omitempty"`
	Contact        string            `json:"contact,omitempty"`
	Notes          string            `json:"notes,omitempty"`
	// Collector self-update: a rollout ring and/or a pinned version for this
	// client's collectors (provider staff only; see server/h_updates.go).
	UpdateRing    string    `json:"update_ring,omitempty"`
	UpdateVersion string    `json:"update_version,omitempty"`
	CreatedAt     time.Time `json:"created_at"`
	UpdatedAt     time.Time `json:"updated_at"`
}

// User is a dashboard user (provider staff or client user).
type User struct {
	ID           string    `json:"id"`
	Email        string    `json:"email"`
	Name         string    `json:"name"`
	TenantID     string    `json:"tenant_id"` // "" for MSSP staff
	Role         string    `json:"role"`
	TenantAccess []string  `json:"tenant_access,omitempty"` // MSSP staff: restrict to these tenants (empty = all)
	EntraOID     string    `json:"entra_oid,omitempty"`
	EntraTID     string    `json:"entra_tid,omitempty"`
	PasswordHash string    `json:"password_hash,omitempty"` // local accounts only
	TokenVersion int       `json:"token_version"`           // bump to revoke sessions
	Disabled     bool      `json:"disabled"`
	LastLogin    time.Time `json:"last_login,omitzero"`
	Source       string    `json:"source,omitempty"` // local, entra, jit, invited
	CreatedAt    time.Time `json:"created_at"`

	// Invitation (cleared once accepted). Only the SHA-256 of the token is kept.
	InviteHash    string    `json:"invite_hash,omitempty"`
	InviteExpires time.Time `json:"invite_expires,omitzero"`
	InvitedBy     string    `json:"invited_by,omitempty"`
	SignIn        string    `json:"sign_in,omitempty"` // how this user signs in: entra, local or sso:<connection>

	// Single sign-on link: "<connection id>|<subject>" from the identity provider.
	IdpKey string `json:"idp_key,omitempty"`

	// Authenticator-app MFA for local accounts (secret encrypted at rest).
	TOTPSecretEnc  string `json:"totp_secret_enc,omitempty"`
	TOTPPendingEnc string `json:"totp_pending_enc,omitempty"` // during enrollment
	TOTPLastStep   int64  `json:"totp_last_step,omitempty"`
}

// Public returns a copy safe to return from the API.
func (u User) Public() User {
	u.PasswordHash, u.InviteHash, u.TOTPSecretEnc, u.TOTPPendingEnc, u.TOTPLastStep = "", "", "", "", 0
	return u
}

// UserView is what the API shows about a user's sign-in state.
type UserView struct {
	User
	InvitePending bool `json:"invite_pending"`
	MFA           bool `json:"mfa"`
	HasPassword   bool `json:"has_password"`
}

// View returns the public user plus derived sign-in state.
func (u User) View() UserView {
	return UserView{User: u.Public(), InvitePending: u.InviteHash != "", MFA: u.TOTPSecretEnc != "", HasPassword: u.PasswordHash != ""}
}

// APIKey grants programmatic access (XDR/SOAR/cloud integrations, OneVision).
type APIKey struct {
	ID        string    `json:"id"`
	TenantID  string    `json:"tenant_id"` // "" = provider-wide key
	Name      string    `json:"name"`
	Prefix    string    `json:"prefix"`
	Hash      string    `json:"hash,omitempty"`
	Scopes    []string  `json:"scopes"`
	CreatedBy string    `json:"created_by"`
	CreatedAt time.Time `json:"created_at"`
	LastUsed  time.Time `json:"last_used,omitzero"`
	ExpiresAt time.Time `json:"expires_at,omitzero"`
	Disabled  bool      `json:"disabled"`
}

// Public strips the hash.
func (k APIKey) Public() APIKey { k.Hash = ""; return k }

// API key scopes.
const (
	ScopeRead      = "read"      // events, alerts, incidents, dashboards
	ScopeWrite     = "write"     // triage: update alerts/incidents, comments
	ScopeIngest    = "ingest"    // push events
	ScopeAdmin     = "admin"     // manage config
	ScopeOneVision = "onevision" // OneVision summary endpoints
)

// CollectorStats is reported by the on-site collector heartbeat.
type CollectorStats struct {
	Received   uint64          `json:"received"`
	Forwarded  uint64          `json:"forwarded"`
	Dropped    uint64          `json:"dropped"`
	Spooled    uint64          `json:"spooled_bytes"`
	SpoolFiles int             `json:"spool_files"`
	EPS        float64         `json:"eps"`
	UptimeSec  int64           `json:"uptime_sec"`
	Inputs     []InputStat     `json:"inputs,omitempty"`
	Sources    []string        `json:"sources,omitempty"` // device IPs seen recently
	Scan       *scanner.Status `json:"scan,omitempty"`
}

// InputStat is per-input counters.
type InputStat struct {
	Name   string `json:"name"`
	Type   string `json:"type"`
	Listen string `json:"listen,omitempty"`
	Events uint64 `json:"events"`
	Errors uint64 `json:"errors"`
}

// Collector is an on-site forwarder (Docker or LXC).
type Collector struct {
	ID            string         `json:"id"`
	TenantID      string         `json:"tenant_id"`
	Name          string         `json:"name"`
	Site          string         `json:"site,omitempty"`
	TokenHash     string         `json:"token_hash,omitempty"`
	TokenPrefix   string         `json:"token_prefix"`
	Version       string         `json:"version,omitempty"`
	Hostname      string         `json:"hostname,omitempty"`
	IP            string         `json:"ip,omitempty"`
	LastSeen      time.Time      `json:"last_seen,omitzero"`
	Stats         CollectorStats `json:"stats"`
	Config        string         `json:"config,omitempty"` // centrally managed inputs (YAML)
	ConfigVersion int            `json:"config_version"`
	// Network scanning (internal/scanner). ScanRequest is a "scan now" id the
	// collector picks up on its next heartbeat.
	Scan        *scanner.Settings `json:"scan,omitempty"`
	ScanVersion int               `json:"scan_version"`
	ScanRequest string            `json:"scan_request,omitempty"`
	CreatedAt   time.Time         `json:"created_at"`

	// Self-update. OS/Arch and Update are reported by the collector; the rest
	// is set by provider staff. UpdateAttempt goes up when staff ask a
	// collector to retry a version it rolled back or refused.
	OS            string           `json:"os,omitempty"`
	Arch          string           `json:"arch,omitempty"`
	UpdateRing    string           `json:"update_ring,omitempty"`
	UpdateVersion string           `json:"update_version,omitempty"`
	UpdateAttempt int              `json:"update_attempt,omitempty"`
	Update        *CollectorUpdate `json:"update,omitempty"`
}

// CollectorUpdate is the collector's self-update state from its last heartbeat.
type CollectorUpdate struct {
	Mode    string    `json:"mode"`             // self, container, disabled
	Reason  string    `json:"reason,omitempty"` // why disabled
	Key     string    `json:"key,omitempty"`    // trusted release key ids
	State   string    `json:"state,omitempty"`  // downloading, restarting, updated, rolled_back, failed, image_update_needed
	From    string    `json:"from,omitempty"`
	To      string    `json:"to,omitempty"`
	Error   string    `json:"error,omitempty"`
	Attempt int       `json:"attempt,omitempty"`
	At      time.Time `json:"at,omitzero"`
	Blocked bool      `json:"blocked,omitempty"` // won't retry To until UpdateAttempt goes up
}

// Public strips the token hash.
func (c Collector) Public() Collector { c.TokenHash = ""; return c }

// Status derives online/stale/offline from LastSeen.
func (c Collector) Status(now time.Time) string {
	switch {
	case c.LastSeen.IsZero():
		return "pending"
	case now.Sub(c.LastSeen) < 2*time.Minute:
		return "online"
	case now.Sub(c.LastSeen) < 15*time.Minute:
		return "stale"
	}
	return "offline"
}

// Connector pulls data from a cloud API (SentinelOne, Huntress, NinjaOne, ...).
type Connector struct {
	ID           string            `json:"id"`
	TenantID     string            `json:"tenant_id"` // "" = provider-level connector fanning out via TenantMap
	Type         string            `json:"type"`
	Name         string            `json:"name"`
	Enabled      bool              `json:"enabled"`
	Config       map[string]string `json:"config,omitempty"`      // non-secret settings (base URL, region...)
	SecretsEnc   string            `json:"secrets_enc,omitempty"` // AES-GCM encrypted JSON map
	SecretKeys   []string          `json:"secret_keys,omitempty"` // names of stored secrets (for the UI)
	TenantMap    map[string]string `json:"tenant_map,omitempty"`  // external org/site id -> tenant id
	IntervalSec  int               `json:"interval_sec"`
	Checkpoint   string            `json:"checkpoint,omitempty"`
	LastRun      time.Time         `json:"last_run,omitzero"`
	LastSuccess  time.Time         `json:"last_success,omitzero"`
	LastError    string            `json:"last_error,omitempty"`
	LastCount    int               `json:"last_count"`
	TotalCount   uint64            `json:"total_count"`
	UnmappedOrgs map[string]string `json:"unmapped_orgs,omitempty"` // external id -> name, seen but unmapped
	CreatedAt    time.Time         `json:"created_at"`
}

// Public strips encrypted secrets.
func (c Connector) Public() Connector { c.SecretsEnc = ""; return c }

// Rule is a detection rule (YAML source is authoritative).
type Rule struct {
	ID              string    `json:"id"`
	TenantID        string    `json:"tenant_id"` // "" = global (all tenants)
	Name            string    `json:"name"`
	Description     string    `json:"description,omitempty"`
	Type            string    `json:"type"`
	Severity        uint8     `json:"severity"`
	Enabled         bool      `json:"enabled"`
	BuiltIn         bool      `json:"built_in"`
	Tactics         []string  `json:"tactics,omitempty"`
	Techniques      []string  `json:"techniques,omitempty"`
	Source          string    `json:"source"`
	DisabledTenants []string  `json:"disabled_tenants,omitempty"`
	CreatedBy       string    `json:"created_by,omitempty"`
	CreatedAt       time.Time `json:"created_at"`
	UpdatedAt       time.Time `json:"updated_at"`
}

// Alert statuses.
const (
	AlertNew           = "new"
	AlertAcknowledged  = "acknowledged"
	AlertInProgress    = "in_progress"
	AlertResolved      = "resolved"
	AlertFalsePositive = "false_positive"
)

// Alert is one detection (rule hit, NDR analytic or vendor detection).
type Alert struct {
	ID          string              `json:"id"`
	TenantID    string              `json:"tenant_id"`
	RuleID      string              `json:"rule_id"`
	RuleName    string              `json:"rule_name"`
	Title       string              `json:"title"`
	Description string              `json:"description,omitempty"`
	Severity    uint8               `json:"severity"`
	Status      string              `json:"status"`
	Source      string              `json:"source"` // rule, ndr, intel, vendor:sentinelone ...
	SourceTypes []string            `json:"source_types,omitempty"`
	Tactics     []string            `json:"tactics,omitempty"`
	Techniques  []string            `json:"techniques,omitempty"`
	Entities    map[string][]string `json:"entities,omitempty"`
	EventIDs    []string            `json:"event_ids,omitempty"`
	Sample      *schema.Event       `json:"sample,omitempty"`
	Count       int                 `json:"count"`
	FirstSeen   time.Time           `json:"first_seen"`
	LastSeen    time.Time           `json:"last_seen"`
	IncidentID  string              `json:"incident_id,omitempty"`
	DedupKey    string              `json:"dedup_key,omitempty"`
	Assignee    string              `json:"assignee,omitempty"`
	CreatedAt   time.Time           `json:"created_at"`
	UpdatedAt   time.Time           `json:"updated_at"`
}

// Incident statuses.
const (
	IncidentOpen          = "open"
	IncidentInvestigating = "investigating"
	IncidentContained     = "contained"
	IncidentResolved      = "resolved"
	IncidentFalsePositive = "false_positive"
)

// Comment on an incident.
type Comment struct {
	ID     string    `json:"id"`
	Author string    `json:"author"`
	Text   string    `json:"text"`
	At     time.Time `json:"at"`
}

// TimelineEntry records incident activity.
type TimelineEntry struct {
	At    time.Time `json:"at"`
	Kind  string    `json:"kind"` // alert, status, assign, comment, merge
	Text  string    `json:"text"`
	Actor string    `json:"actor,omitempty"`
}

// Incident groups correlated alerts sharing entities (the XDR "story").
type Incident struct {
	ID       string `json:"id"`
	TenantID string `json:"tenant_id"`
	Number   int    `json:"number"`
	Title    string `json:"title"`
	Summary  string `json:"summary,omitempty"`
	Severity uint8  `json:"severity"`
	// BaseSeverity is the highest severity its alerts reported; Severity is that,
	// raised by the score, unless an analyst set SeverityOverride.
	BaseSeverity     uint8               `json:"base_severity,omitempty"`
	SeverityOverride uint8               `json:"severity_override,omitempty"`
	Score            int                 `json:"score"`
	Status           string              `json:"status"`
	Assignee         string              `json:"assignee,omitempty"`
	AlertIDs         []string            `json:"alert_ids"`
	Entities         map[string][]string `json:"entities,omitempty"`
	Tactics          []string            `json:"tactics,omitempty"`
	Techniques       []string            `json:"techniques,omitempty"`
	Sources          []string            `json:"sources,omitempty"`
	FirstSeen        time.Time           `json:"first_seen"`
	LastSeen         time.Time           `json:"last_seen"`
	CreatedAt        time.Time           `json:"created_at"`
	UpdatedAt        time.Time           `json:"updated_at"`
	AckedAt          time.Time           `json:"acked_at,omitzero"`
	ResolvedAt       time.Time           `json:"resolved_at,omitzero"`
	Resolution       string              `json:"resolution,omitempty"`
	Comments         []Comment           `json:"comments,omitempty"`
	Timeline         []TimelineEntry     `json:"timeline,omitempty"`
	ExternalRef      map[string]string   `json:"external_ref,omitempty"` // ticket ids in PSA/ITSM
	// HostRisk lists involved hosts with known vulnerabilities; it adds up to
	// 20 points to Score so attacks on exposed, unpatched systems rank first.
	HostRisk []HostRisk `json:"host_risk,omitempty"`
	// CVEs named by its alerts (exploit signatures, vendor detections).
	CVEs []string `json:"cves,omitempty"`
	// Privileged directory accounts involved; they add points to Score.
	Privileged []PrivilegedUser `json:"privileged,omitempty"`
}

// HostRisk is the vulnerability picture of one host involved in an incident
// (open and accepted findings; fixed ones don't count).
type HostRisk struct {
	IP   string   `json:"ip,omitempty"`
	Host string   `json:"host,omitempty"`
	KEV  []string `json:"kev,omitempty"` // known-exploited CVEs, worst first (at most 5)
	// Targeted: CVEs the incident's alerts name that are open on this host,
	// i.e. the attack aims at a weakness this host is known to have.
	Targeted []string `json:"targeted,omitempty"`
	Critical int      `json:"critical"`
	High     int      `json:"high"`
	Exposed  []string `json:"exposed,omitempty"`  // internet-exposure findings
	Accepted int      `json:"accepted,omitempty"` // how many of these are accepted risks
	Points   int      `json:"points"`             // contribution to the incident score
}

// AuditEntry records user and system actions.
type AuditEntry struct {
	ID         string    `json:"id"`
	TenantID   string    `json:"tenant_id"`
	UserID     string    `json:"user_id"`
	UserEmail  string    `json:"user_email"`
	Action     string    `json:"action"`
	Resource   string    `json:"resource"`
	ResourceID string    `json:"resource_id,omitempty"`
	Detail     string    `json:"detail,omitempty"`
	IP         string    `json:"ip,omitempty"`
	At         time.Time `json:"at"`
}

// Indicator is a threat-intel IOC.
type Indicator struct {
	ID          string    `json:"id"`
	TenantID    string    `json:"tenant_id"` // "" = all tenants
	Type        string    `json:"type"`      // ip, cidr, domain, hash, url
	Value       string    `json:"value"`
	Source      string    `json:"source"`
	Severity    uint8     `json:"severity"`
	Description string    `json:"description,omitempty"`
	ExpiresAt   time.Time `json:"expires_at,omitzero"`
	CreatedAt   time.Time `json:"created_at"`
	// From a threat-intel feed: the threat it belongs to (malware family,
	// botnet, phishing), the feed, its confidence and a reference link.
	Threat     string    `json:"threat,omitempty"`
	FeedID     string    `json:"feed_id,omitempty"`
	Confidence int       `json:"confidence,omitempty"`
	Ref        string    `json:"ref,omitempty"`
	LastSeen   time.Time `json:"last_seen,omitzero"`
}

// Identity is an account from a client's directory (Entra ID or on-premises
// Active Directory), kept in sync so analysts know who is privileged,
// disabled or stale when an account shows up in an incident.
type Identity struct {
	ID            string    `json:"id"`
	TenantID      string    `json:"tenant_id"`
	Source        string    `json:"source"`    // entra, ad
	Directory     string    `json:"directory"` // Entra tenant id, or AD domain (corp.example.com)
	ExternalID    string    `json:"external_id,omitempty"`
	UPN           string    `json:"upn,omitempty"`
	Email         string    `json:"email,omitempty"`
	SAM           string    `json:"sam,omitempty"` // AD sAMAccountName
	DisplayName   string    `json:"display_name,omitempty"`
	Kind          string    `json:"kind,omitempty"` // member, guest, service
	Enabled       bool      `json:"enabled"`
	Privileged    bool      `json:"privileged"`
	PrivilegedVia []string  `json:"privileged_via,omitempty"` // admin roles or groups
	Groups        []string  `json:"groups,omitempty"`         // at most 50
	LastLogon     time.Time `json:"last_logon,omitzero"`
	PasswordSet   time.Time `json:"password_set,omitzero"`
	Created       time.Time `json:"created,omitzero"`
	SyncedAt      time.Time `json:"synced_at"`
}

// PrivilegedUser is a privileged directory account involved in an incident.
type PrivilegedUser struct {
	User   string   `json:"user"`
	Via    []string `json:"via,omitempty"`
	Source string   `json:"source"`
	Stale  bool     `json:"stale,omitempty"`    // no sign-in for 90 days
	Off    bool     `json:"disabled,omitempty"` // disabled in the directory, yet active here
}

// Notification is an outbound channel for alerts/incidents.
type Notification struct {
	ID          string    `json:"id"`
	TenantID    string    `json:"tenant_id"` // "" = provider channel for all tenants
	Name        string    `json:"name"`
	Type        string    `json:"type"` // webhook, teams, slack
	URLEnc      string    `json:"url_enc,omitempty"`
	URLHint     string    `json:"url_hint,omitempty"`
	SecretEnc   string    `json:"secret_enc,omitempty"` // HMAC signing secret for generic webhooks
	MinSeverity uint8     `json:"min_severity"`
	Events      []string  `json:"events"` // incident.created, incident.updated, alert.created
	Enabled     bool      `json:"enabled"`
	LastSent    time.Time `json:"last_sent,omitzero"`
	LastError   string    `json:"last_error,omitempty"`
	CreatedAt   time.Time `json:"created_at"`
}

// Public strips secrets.
func (n Notification) Public() Notification { n.URLEnc, n.SecretEnc = "", ""; return n }

// SavedSearch is a stored query.
type SavedSearch struct {
	ID        string    `json:"id"`
	TenantID  string    `json:"tenant_id"`
	UserID    string    `json:"user_id"`
	Name      string    `json:"name"`
	Query     string    `json:"query"`
	Range     string    `json:"range,omitempty"`
	Shared    bool      `json:"shared"`
	CreatedAt time.Time `json:"created_at"`
}

// Vulnerability is a finding imported from a scanner (foundation for built-in scanning).
type Vulnerability struct {
	ID          string    `json:"id"`
	TenantID    string    `json:"tenant_id"`
	AssetIP     string    `json:"asset_ip,omitempty"`
	AssetHost   string    `json:"asset_host,omitempty"`
	Port        int       `json:"port,omitempty"`
	Proto       string    `json:"proto,omitempty"`
	CVE         string    `json:"cve,omitempty"`
	Check       string    `json:"check,omitempty"` // scanner check id (lg-…, nuclei:…, "cve" for version matches)
	Title       string    `json:"title"`
	Severity    uint8     `json:"severity"`
	CVSS        float64   `json:"cvss,omitempty"`
	EPSS        float64   `json:"epss,omitempty"`
	KEV         bool      `json:"kev,omitempty"`
	Product     string    `json:"product,omitempty"`
	Version     string    `json:"version,omitempty"`
	CPE         string    `json:"cpe,omitempty"`
	Evidence    string    `json:"evidence,omitempty"`
	Confidence  string    `json:"confidence,omitempty"` // confirmed (observed), version (inferred from product version)
	Scanner     string    `json:"scanner"`
	Status      string    `json:"status"` // open, fixed, accepted
	Note        string    `json:"note,omitempty"`
	Solution    string    `json:"solution,omitempty"`
	References  []string  `json:"references,omitempty"`
	CollectorID string    `json:"collector_id,omitempty"`
	ScanID      string    `json:"scan_id,omitempty"`
	FirstSeen   time.Time `json:"first_seen"`
	LastSeen    time.Time `json:"last_seen"`
	FixedAt     time.Time `json:"fixed_at,omitzero"`
}

// ScanRun records one network scan received from a collector.
type ScanRun struct {
	ID            string         `json:"id"`
	TenantID      string         `json:"tenant_id"`
	CollectorID   string         `json:"collector_id"`
	CollectorName string         `json:"collector_name"`
	Requested     string         `json:"requested,omitempty"`
	Engine        string         `json:"engine"`
	Started       time.Time      `json:"started"`
	Finished      time.Time      `json:"finished"`
	Received      time.Time      `json:"received"`
	Targets       []string       `json:"targets"`
	Ports         int            `json:"ports"`
	HostsScanned  int            `json:"hosts_scanned"`
	HostsUp       int            `json:"hosts_up"`
	Services      int            `json:"services"`
	Findings      map[string]int `json:"findings"` // open findings on scanned hosts, by severity name
	NewFindings   int            `json:"new_findings"`
	FixedFindings int            `json:"fixed_findings"`
	CVELookups    int            `json:"cve_lookups"`
	Partial       bool           `json:"partial,omitempty"`
	Status        string         `json:"status"` // processing, complete, error
	Error         string         `json:"error,omitempty"`
}

// Asset is a host discovered by network scanning.
type Asset struct {
	ID           string            `json:"id"`
	TenantID     string            `json:"tenant_id"`
	IP           string            `json:"ip"`
	Hostname     string            `json:"hostname,omitempty"`
	OS           string            `json:"os,omitempty"`
	Services     []scanner.Service `json:"services"`
	OpenFindings map[string]int    `json:"open_findings"` // by severity name
	KEV          bool              `json:"kev,omitempty"` // has an open known-exploited CVE
	CollectorID  string            `json:"collector_id,omitempty"`
	LastScanID   string            `json:"last_scan_id,omitempty"`
	FirstSeen    time.Time         `json:"first_seen"`
	LastSeen     time.Time         `json:"last_seen"`
}
