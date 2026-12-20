// Package correlate turns detections into alerts (with de-duplication) and
// groups related alerts into incidents by shared entities — the XDR "story":
// a phishing email, the endpoint alert on the recipient's laptop and the
// beaconing flow from that laptop's IP become one incident.
package correlate

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/bhd-cap/logged/internal/detect"
	"github.com/bhd-cap/logged/internal/meta"
	"github.com/bhd-cap/logged/internal/schema"
)

// Event kinds emitted to notifiers.
const (
	EvAlertCreated    = "alert.created"
	EvIncidentCreated = "incident.created"
	EvIncidentUpdated = "incident.updated"
)

// Notice is emitted when something notable changes.
type Notice struct {
	Kind     string
	Alert    *meta.Alert
	Incident *meta.Incident
}

// Correlator links detections into alerts and incidents.
type Correlator struct {
	Meta *meta.Meta
	// Window: alerts join an incident active within this period.
	Window time.Duration
	// MinIncidentSeverity: a single alert at or above this opens an incident on its own.
	MinIncidentSeverity uint8
	// Notify receives notices (may be nil). Must not block for long.
	Notify func(Notice)
	// Risk adds host vulnerability context to incident scores (nil = off).
	Risk *RiskIndex
	// Idents marks privileged directory accounts (nil = not used).
	Idents *IdentityIndex

	mu sync.Mutex // serializes correlation so concurrent alerts don't open duplicate incidents
}

// New returns a correlator with defaults.
func New(m *meta.Meta) *Correlator {
	return &Correlator{Meta: m, Window: 24 * time.Hour, MinIncidentSeverity: schema.SevHigh, Risk: NewRiskIndex(m), Idents: NewIdentityIndex(m)}
}

// Kill-chain order of ATT&CK tactics (for progression scoring and the UI).
var KillChain = []string{"reconnaissance", "resource-development", "initial-access", "execution", "persistence",
	"privilege-escalation", "defense-evasion", "credential-access", "discovery", "lateral-movement", "collection",
	"command-and-control", "exfiltration", "impact"}

var stage = func() map[string]int {
	m := map[string]int{}
	for i, t := range KillChain {
		m[t] = i
	}
	return m
}()

// Handle processes one detection. It returns the alert and, if any, the incident.
func (c *Correlator) Handle(ctx context.Context, d detect.Detection) (*meta.Alert, *meta.Incident, error) {
	if d.TenantID == "" {
		return nil, nil, errors.New("correlate: detection without tenant")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	now := d.Time
	if now.IsZero() {
		now = time.Now().UTC()
	}
	dedup := d.Dedup
	if dedup <= 0 {
		dedup = time.Hour
	}
	// 1. De-duplicate into an existing open alert.
	if d.GroupKey != "" {
		if a, err := c.Meta.FindAlertByDedup(ctx, d.TenantID, d.GroupKey, now.Add(-dedup)); err == nil {
			a.Count++
			if now.After(a.LastSeen) {
				a.LastSeen = now
			}
			if d.Severity > a.Severity {
				a.Severity = d.Severity
			}
			for _, ev := range d.Events {
				if len(a.EventIDs) < 50 {
					a.EventIDs = appendUniq(a.EventIDs, ev.ID)
				}
			}
			mergeEntities(a.Entities, d.Entities)
			if err := c.Meta.PutAlert(ctx, a); err != nil {
				return nil, nil, err
			}
			var inc *meta.Incident
			if a.IncidentID != "" {
				if in, err := c.Meta.GetIncident(ctx, meta.TenantScope(a.TenantID), a.IncidentID); err == nil {
					in.LastSeen = maxTime(in.LastSeen, now)
					if prev := baseSeverity(in); a.Severity > prev {
						in.BaseSeverity = a.Severity
						rescore(in, []*meta.Alert{a}, prev)
					}
					_ = c.Meta.PutIncident(ctx, in)
					inc = in
				}
			}
			return a, inc, nil
		} else if !errors.Is(err, meta.ErrNotFound) {
			return nil, nil, err
		}
	}
	// 2. New alert.
	a := &meta.Alert{
		TenantID: d.TenantID, RuleID: d.RuleID, RuleName: d.RuleName, Title: d.Title, Description: d.Description,
		Severity: d.Severity, Status: meta.AlertNew, Source: d.Source, Tactics: d.Tactics, Techniques: d.Techniques,
		Entities: d.Entities, Count: 1, FirstSeen: now, LastSeen: now, DedupKey: d.GroupKey,
	}
	if a.Entities == nil {
		a.Entities = map[string][]string{}
	}
	for _, ev := range d.Events {
		a.EventIDs = appendUniq(a.EventIDs, ev.ID)
		a.SourceTypes = appendUniq(a.SourceTypes, ev.SourceType)
	}
	if len(d.Events) > 0 {
		s := d.Events[len(d.Events)-1]
		if len(s.Raw) > 2048 {
			s.Raw = s.Raw[:2048]
		}
		a.Sample = &s
	}
	if err := c.Meta.PutAlert(ctx, a); err != nil {
		return nil, nil, err
	}
	c.emit(Notice{Kind: EvAlertCreated, Alert: a})

	// 3. Correlate into an incident.
	inc, created, err := c.correlate(ctx, a, now)
	if err != nil {
		return a, nil, err
	}
	if inc != nil {
		kind := EvIncidentUpdated
		if created {
			kind = EvIncidentCreated
		}
		c.emit(Notice{Kind: kind, Incident: inc, Alert: a})
	}
	return a, inc, nil
}

func (c *Correlator) emit(n Notice) {
	if c.Notify != nil {
		c.Notify(n)
	}
}

// linkable returns the entities used for correlation. Private IPs are only
// used when the alert has no user/host entity (they're often shared NAT,
// gateways or scanners and would glue unrelated alerts together).
func strongEntities(ents map[string][]string) bool {
	return len(ents["user"])+len(ents["host"])+len(ents["hash"]) > 0
}

// linkable returns the entity keys used to link alerts. With privateIPs false,
// RFC1918 addresses are ignored (alerts that carry a user/host/hash link on those).
// IP-only alerts (NDR, flow analytics) link with privateIPs true, so a beacon from
// 10.0.0.12 joins the incident that already contains that host's address.
func linkable(ents map[string][]string, privateIPs bool) map[string]bool {
	out := map[string]bool{}
	strong := !privateIPs
	for kind, vs := range ents {
		for _, v := range vs {
			switch kind {
			case "user":
				if v == "system" || v == "local service" || v == "network service" || v == "anonymous logon" || strings.HasSuffix(v, "$") {
					continue
				}
			case "ip":
				if strong && schema.IsPrivateIP(v) {
					continue
				}
			case "other":
				continue
			}
			out[kind+":"+v] = true
		}
	}
	return out
}

func overlap(a, b map[string]bool) int {
	n := 0
	for k := range a {
		if b[k] {
			n++
		}
	}
	return n
}

func (c *Correlator) correlate(ctx context.Context, a *meta.Alert, now time.Time) (*meta.Incident, bool, error) {
	sc := meta.Scope{Tenants: []string{a.TenantID}}
	usePrivate := !strongEntities(a.Entities)
	mine := linkable(a.Entities, usePrivate)
	if len(mine) > 0 {
		open, err := c.Meta.ListIncidents(ctx, sc, meta.IncidentFilter{Status: []string{meta.IncidentOpen, meta.IncidentInvestigating, meta.IncidentContained},
			From: now.Add(-c.Window), Limit: 200})
		if err != nil {
			return nil, false, err
		}
		var best *meta.Incident
		bestN := 0
		for i := range open {
			if n := overlap(mine, linkable(open[i].Entities, usePrivate)); n > bestN {
				best, bestN = &open[i], n
			}
		}
		if best != nil {
			c.attach(ctx, best, []*meta.Alert{a}, now)
			if err := c.saveIncident(ctx, best, []*meta.Alert{a}); err != nil {
				return nil, false, err
			}
			return best, false, nil
		}
	}
	// Multi-signal: medium alerts from different rules sharing entities open an incident together.
	var group []*meta.Alert
	if a.Severity < c.MinIncidentSeverity && len(mine) > 0 {
		recent, err := c.Meta.ListAlerts(ctx, sc, meta.AlertFilter{From: now.Add(-c.Window), Limit: 300,
			Status: []string{meta.AlertNew, meta.AlertAcknowledged, meta.AlertInProgress}})
		if err != nil {
			return nil, false, err
		}
		rules := map[string]bool{a.RuleID: true}
		for i := range recent {
			r := &recent[i]
			if r.ID == a.ID || r.IncidentID != "" || r.Severity < schema.SevMedium {
				continue
			}
			if overlap(mine, linkable(r.Entities, usePrivate)) > 0 {
				group = append(group, r)
				rules[r.RuleID] = true
			}
		}
		if len(rules) < 2 {
			return nil, false, nil
		}
	} else if a.Severity < c.MinIncidentSeverity {
		return nil, false, nil
	}
	in := &meta.Incident{TenantID: a.TenantID, Status: meta.IncidentOpen, FirstSeen: a.FirstSeen, LastSeen: now, Entities: map[string][]string{}}
	all := append([]*meta.Alert{a}, group...)
	c.attach(ctx, in, all, now)
	if err := c.saveIncident(ctx, in, all); err != nil {
		return nil, false, err
	}
	return in, true, nil
}

// baseSeverity is the highest alert severity (incidents stored before
// BaseSeverity existed inherit their severity once).
func baseSeverity(in *meta.Incident) uint8 {
	if in.BaseSeverity == 0 {
		in.BaseSeverity = in.Severity
	}
	return in.BaseSeverity
}

func (c *Correlator) attach(ctx context.Context, in *meta.Incident, alerts []*meta.Alert, now time.Time) {
	prevSev := baseSeverity(in)
	for _, a := range alerts {
		in.AlertIDs = appendUniq(in.AlertIDs, a.ID)
		mergeEntities(in.Entities, a.Entities)
		for _, t := range a.Tactics {
			in.Tactics = appendUniq(in.Tactics, t)
		}
		for _, t := range a.Techniques {
			in.Techniques = appendUniq(in.Techniques, t)
		}
		src := a.Source
		if strings.HasPrefix(src, "vendor:") {
			src = strings.TrimPrefix(src, "vendor:")
		}
		for _, st := range a.SourceTypes {
			in.Sources = appendUniq(in.Sources, st)
		}
		in.Sources = appendUniq(in.Sources, src)
		texts := []string{a.Title, a.RuleName, a.Description}
		if a.Sample != nil {
			texts = append(texts, a.Sample.Signature, a.Sample.Message)
		}
		for _, id := range CVEsIn(texts...) {
			if len(in.CVEs) < 20 {
				in.CVEs = appendUniq(in.CVEs, id)
			}
		}
		if a.Severity > in.BaseSeverity {
			in.BaseSeverity = a.Severity
		}
		if a.FirstSeen.Before(in.FirstSeen) || in.FirstSeen.IsZero() {
			in.FirstSeen = a.FirstSeen
		}
		in.Timeline = append(in.Timeline, meta.TimelineEntry{At: now, Kind: "alert", Text: fmt.Sprintf("[%s] %s", schema.SeverityName(a.Severity), a.Title)})
	}
	in.LastSeen = maxTime(in.LastSeen, now)
	if c.Risk != nil {
		if hr, err := c.Risk.For(ctx, in.TenantID, in.Entities, in.CVEs); err == nil {
			if riskPoints(hr) > riskPoints(in.HostRisk) {
				in.Timeline = append(in.Timeline, meta.TimelineEntry{At: now, Kind: "risk",
					Text: fmt.Sprintf("%s Score %+d from host risk.", riskSentence(hr), riskPoints(hr)-riskPoints(in.HostRisk))})
			}
			in.HostRisk = hr
		}
	}
	if c.Idents != nil {
		if pu, err := c.Idents.Privileged(ctx, in.TenantID, in.Entities); err == nil {
			if len(pu) > len(in.Privileged) {
				in.Timeline = append(in.Timeline, meta.TimelineEntry{At: now, Kind: "identity",
					Text: fmt.Sprintf("%s Score %+d.", privSentence(pu), privPointsOf(pu)-privPointsOf(in.Privileged))})
			}
			in.Privileged = pu
		}
	}
	if len(in.Timeline) > 500 {
		in.Timeline = in.Timeline[len(in.Timeline)-500:]
	}
	rescore(in, alerts, prevSev)
}

// rescore computes the 0-100 incident score, the severity and the title. The
// score starts from what the alerts reported (never from a severity the score
// itself raised, which would ratchet upwards on every rescore). The title
// follows the most severe alert and only changes when it rises above prevSev.
func rescore(in *meta.Incident, alerts []*meta.Alert, prevSev uint8) {
	base := map[uint8]int{1: 10, 2: 25, 3: 45, 4: 65, 5: 85}[max(baseSeverity(in), 1)]
	score := base
	if n := len(in.Tactics); n > 1 {
		score += min(15, (n-1)*5)
	}
	if n := len(in.Sources); n > 1 { // corroborated across tools (firewall + EDR + identity)
		score += min(10, (n-1)*4)
	}
	if n := len(in.AlertIDs); n > 2 {
		score += min(5, n-2)
	}
	lo, hi := 99, -1
	for _, t := range in.Tactics {
		if s, ok := stage[t]; ok {
			lo, hi = min(lo, s), max(hi, s)
		}
	}
	if hi-lo >= 4 { // spans several kill-chain stages
		score += 5
	}
	score += riskPoints(in.HostRisk)     // the target is known to be vulnerable
	score += privPointsOf(in.Privileged) // an admin account is involved
	in.Score = min(100, score)
	sev := in.BaseSeverity
	switch {
	case in.Score >= 85:
		sev = max(sev, schema.SevCritical)
	case in.Score >= 65:
		sev = max(sev, schema.SevHigh)
	}
	if in.SeverityOverride != 0 {
		sev = in.SeverityOverride // an analyst's call stands
	}
	in.Severity = sev
	// Title: most severe alert + primary entity.
	var top *meta.Alert
	for _, a := range alerts {
		if top == nil || a.Severity > top.Severity {
			top = a
		}
	}
	base0 := strings.TrimPrefix(in.Title, "Multi-stage activity: ")
	if top != nil && (in.Title == "" || top.Severity > prevSev) {
		base0 = top.Title
	}
	if base0 != "" {
		if len(in.Tactics) >= 3 {
			in.Title = "Multi-stage activity: " + base0
		} else {
			in.Title = base0
		}
	}
	in.Summary = summarize(in)
}

var sourceNames = map[string]string{"rule": "", "ndr": "network analytics", "ueba": "identity analytics", "intel": "threat intel",
	"checkpoint": "Check Point", "fortinet": "FortiGate", "paloalto": "Palo Alto", "cisco_asa": "Cisco ASA", "sonicwall": "SonicWall",
	"meraki": "Meraki", "pfsense": "pfSense", "linux": "Linux", "windows": "Windows", "zeek": "Zeek", "suricata": "Suricata",
	"netflow": "NetFlow", "sentinelone": "SentinelOne", "huntress": "Huntress", "ninjaone": "NinjaOne", "harmony_email": "Harmony Email",
	"entra_id": "Entra ID", "m365_defender": "Defender XDR", "zabbix": "Zabbix"}

func summarize(in *meta.Incident) string {
	var srcs []string
	for _, s := range in.Sources {
		n, ok := sourceNames[s]
		if !ok {
			n = s
		}
		if n != "" {
			srcs = appendUniq(srcs, n)
		}
	}
	n := len(in.AlertIDs)
	s := fmt.Sprintf("%d alert", n)
	if n != 1 {
		s += "s"
	}
	if len(srcs) > 0 {
		s += " from " + strings.Join(srcs, ", ")
	}
	s += "."
	var parts []string
	for _, k := range []struct{ kind, label string }{{"user", "Users"}, {"host", "Hosts"}, {"ip", "Addresses"}} {
		if vs := in.Entities[k.kind]; len(vs) > 0 {
			shown := vs
			if len(shown) > 3 {
				shown = shown[:3]
			}
			p := k.label + ": " + strings.Join(shown, ", ")
			if len(vs) > 3 {
				p += fmt.Sprintf(" and %d more", len(vs)-3)
			}
			parts = append(parts, p)
		}
	}
	if len(parts) > 0 {
		s += " " + strings.Join(parts, ". ") + "."
	}
	if r := riskSentence(in.HostRisk); r != "" {
		s += " " + r
	}
	if r := privSentence(in.Privileged); r != "" {
		s += " " + r
	}
	return s
}

func (c *Correlator) saveIncident(ctx context.Context, in *meta.Incident, alerts []*meta.Alert) error {
	if err := c.Meta.PutIncident(ctx, in); err != nil {
		return err
	}
	for _, a := range alerts {
		if a.IncidentID == in.ID {
			continue
		}
		a.IncidentID = in.ID
		if err := c.Meta.PutAlert(ctx, a); err != nil {
			return err
		}
	}
	return nil
}

func mergeEntities(dst, src map[string][]string) {
	if dst == nil {
		return
	}
	for k, vs := range src {
		for _, v := range vs {
			if len(dst[k]) < 50 {
				dst[k] = appendUniq(dst[k], v)
			}
		}
	}
}

func appendUniq(s []string, v string) []string {
	if v == "" {
		return s
	}
	for _, x := range s {
		if x == v {
			return s
		}
	}
	return append(s, v)
}

func maxTime(a, b time.Time) time.Time {
	if a.After(b) {
		return a
	}
	return b
}
