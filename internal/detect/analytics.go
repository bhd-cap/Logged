package detect

import (
	"fmt"
	"math"
	"net"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/bhd-cap/logged/internal/schema"
)

// Analytics are built-in stateful NDR/UEBA detections that don't fit the rule language.
type Analytics struct {
	mu sync.Mutex

	BeaconEnabled bool
	BeaconMinHits int
	BeaconMaxCV   float64
	BeaconMinGap  time.Duration
	BeaconMaxGap  time.Duration
	BeaconIgnore  map[uint16]bool
	ExfilEnabled  bool
	ExfilMinBytes uint64
	ExfilFactor   float64
	TravelEnabled bool
	TravelMaxKmh  float64
	VendorEnabled bool
	VendorMinSev  uint8
	MaxKeys       int
	beacons       map[string]*beaconState
	exfil         map[string]*exfilState
	travel        map[string]*travelState
	cooldown      map[string]time.Time
}

// NewAnalytics returns analytics with production defaults.
func NewAnalytics() *Analytics {
	return &Analytics{
		BeaconEnabled: true, BeaconMinHits: 12, BeaconMaxCV: 0.15, BeaconMinGap: 10 * time.Second, BeaconMaxGap: 2 * time.Hour,
		BeaconIgnore: map[uint16]bool{53: true, 123: true, 67: true, 68: true, 137: true, 161: true, 162: true, 514: true, 5353: true},
		ExfilEnabled: true, ExfilMinBytes: 1 << 30, ExfilFactor: 10,
		TravelEnabled: true, TravelMaxKmh: 900,
		VendorEnabled: true, VendorMinSev: schema.SevLow,
		MaxKeys: 200_000,
		beacons: map[string]*beaconState{}, exfil: map[string]*exfilState{}, travel: map[string]*travelState{}, cooldown: map[string]time.Time{},
	}
}

type beaconState struct {
	times []time.Time
	bytes uint64
	last  time.Time
}

type exfilState struct {
	hour     time.Time
	cur      uint64
	baseline float64
	hours    int
	fired    bool
	last     time.Time
}

type travelState struct {
	country  string
	lat, lon float64
	hasGeo   bool
	ip       string
	at       time.Time
}

// Process runs all enabled analytics.
func (a *Analytics) Process(ev *schema.Event) []Detection {
	var out []Detection
	if a.VendorEnabled && ev.Category == schema.CatAlert && ev.Severity >= a.VendorMinSev {
		out = append(out, vendorDetection(ev))
	}
	if ev.Category == schema.CatNetwork && ev.Direction == schema.DirOutbound {
		if a.BeaconEnabled && !a.BeaconIgnore[ev.DstPort] && ev.Action != "deny" {
			if d, ok := a.beacon(ev); ok {
				out = append(out, d)
			}
		}
		if a.ExfilEnabled && ev.BytesOut > 0 {
			if d, ok := a.exfiltration(ev); ok {
				out = append(out, d)
			}
		}
	}
	if a.TravelEnabled && ev.Category == schema.CatAuthentication && ev.Outcome == schema.OutcomeSuccess && ev.User != "" {
		if d, ok := a.impossibleTravel(ev); ok {
			out = append(out, d)
		}
	}
	return out
}

func (a *Analytics) cooled(key string, now time.Time, d time.Duration) bool {
	if t, ok := a.cooldown[key]; ok && now.Sub(t) < d && now.After(t.Add(-d)) {
		return false
	}
	a.cooldown[key] = now
	return true
}

// beacon flags highly periodic outbound connections (C2 heartbeat pattern).
func (a *Analytics) beacon(ev *schema.Event) (Detection, bool) {
	if ev.SrcIP == "" || ev.DstIP == "" {
		return Detection{}, false
	}
	key := ev.TenantID + "|" + ev.SrcIP + "|" + ev.DstIP + "|" + strconv.Itoa(int(ev.DstPort))
	a.mu.Lock()
	defer a.mu.Unlock()
	st := a.beacons[key]
	if st == nil {
		if len(a.beacons) >= a.MaxKeys {
			return Detection{}, false
		}
		st = &beaconState{}
		a.beacons[key] = st
	}
	// Collapse bursts (several flow records for one check-in).
	if n := len(st.times); n > 0 && ev.Timestamp.Sub(st.times[n-1]) < time.Second {
		return Detection{}, false
	}
	st.times = append(st.times, ev.Timestamp)
	st.bytes += ev.BytesOut + ev.BytesIn
	st.last = ev.Timestamp
	if len(st.times) > 48 {
		st.times = st.times[len(st.times)-48:]
	}
	if len(st.times) < a.BeaconMinHits {
		return Detection{}, false
	}
	ts := append([]time.Time(nil), st.times...)
	sort.Slice(ts, func(i, j int) bool { return ts[i].Before(ts[j]) })
	var gaps []float64
	for i := 1; i < len(ts); i++ {
		gaps = append(gaps, ts[i].Sub(ts[i-1]).Seconds())
	}
	mean, sd := meanStd(gaps)
	if mean < a.BeaconMinGap.Seconds() || mean > a.BeaconMaxGap.Seconds() || mean == 0 {
		return Detection{}, false
	}
	cv := sd / mean
	if cv > a.BeaconMaxCV {
		return Detection{}, false
	}
	if !a.cooled("beacon|"+key, ev.Timestamp, 6*time.Hour) {
		return Detection{}, false
	}
	sev := schema.SevMedium
	if cv < 0.05 && len(ts) >= 24 {
		sev = schema.SevHigh
	}
	d := Detection{
		TenantID: ev.TenantID, RuleID: "ndr-beaconing", RuleName: "Periodic beaconing (C2 heartbeat)",
		Title:       fmt.Sprintf("Beaconing from %s to %s:%d every ~%s", ev.SrcIP, ev.DstIP, ev.DstPort, (time.Duration(mean) * time.Second).Round(time.Second)),
		Description: fmt.Sprintf("%d connections with a mean interval of %.0fs and jitter (CV) of %.2f — consistent with automated command-and-control check-ins. Validate the destination and the process on %s.", len(ts), mean, cv, ev.SrcIP),
		Severity:    sev, Source: "ndr", Tactics: []string{"command-and-control"}, Techniques: []string{"T1071", "T1573"},
		Entities: map[string][]string{}, GroupKey: "ndr-beaconing|" + key, Dedup: 6 * time.Hour, Time: ev.Timestamp,
		Events: []schema.Event{evidenceCopy(ev)},
	}
	addEntity(d.Entities, "ip", ev.SrcIP)
	addEntity(d.Entities, "ip", ev.DstIP)
	addEntity(d.Entities, "host", ev.SrcHost)
	addEntity(d.Entities, "domain", ev.Domain)
	return d, true
}

// exfiltration flags an hourly outbound volume far above the host's baseline.
func (a *Analytics) exfiltration(ev *schema.Event) (Detection, bool) {
	if ev.SrcIP == "" {
		return Detection{}, false
	}
	key := ev.TenantID + "|" + ev.SrcIP
	hour := ev.Timestamp.Truncate(time.Hour)
	a.mu.Lock()
	defer a.mu.Unlock()
	st := a.exfil[key]
	if st == nil {
		if len(a.exfil) >= a.MaxKeys {
			return Detection{}, false
		}
		st = &exfilState{hour: hour}
		a.exfil[key] = st
	}
	st.last = ev.Timestamp
	if hour.After(st.hour) {
		// close the previous hour into the EWMA baseline
		if st.hours == 0 {
			st.baseline = float64(st.cur)
		} else {
			st.baseline = 0.7*st.baseline + 0.3*float64(st.cur)
		}
		st.hours++
		st.hour, st.cur, st.fired = hour, 0, false
	} else if hour.Before(st.hour) {
		return Detection{}, false // late event for a closed hour
	}
	st.cur += ev.BytesOut
	if st.fired || st.cur < a.ExfilMinBytes {
		return Detection{}, false
	}
	limit := math.Max(float64(a.ExfilMinBytes), st.baseline*a.ExfilFactor)
	if st.hours < 3 { // no baseline yet: require 5x the absolute floor
		limit = math.Max(limit, float64(a.ExfilMinBytes)*5)
	}
	if float64(st.cur) < limit {
		return Detection{}, false
	}
	st.fired = true
	d := Detection{
		TenantID: ev.TenantID, RuleID: "ndr-exfil-volume", RuleName: "Outbound data volume anomaly",
		Title:       fmt.Sprintf("%s sent %s outbound this hour (baseline %s)", ev.SrcIP, humanBytes(st.cur), humanBytes(uint64(st.baseline))),
		Description: "Hourly outbound volume from this host is far above its learned baseline. Possible data exfiltration, backup misconfiguration or large upload — confirm the destination and the user.",
		Severity:    schema.SevHigh, Source: "ndr", Tactics: []string{"exfiltration"}, Techniques: []string{"T1041", "T1048"},
		Entities: map[string][]string{}, GroupKey: "ndr-exfil|" + key + "|" + hour.Format(time.RFC3339), Dedup: 3 * time.Hour, Time: ev.Timestamp,
		Events: []schema.Event{evidenceCopy(ev)},
	}
	addEntity(d.Entities, "ip", ev.SrcIP)
	addEntity(d.Entities, "host", ev.SrcHost)
	addEntity(d.Entities, "user", ev.User)
	return d, true
}

// impossibleTravel compares consecutive successful sign-ins for a user.
func (a *Analytics) impossibleTravel(ev *schema.Event) (Detection, bool) {
	country := firstNonEmpty(ev.SrcCountry, ev.Attrs["geo_country"])
	lat, err1 := strconv.ParseFloat(ev.Attrs["geo_lat"], 64)
	lon, err2 := strconv.ParseFloat(ev.Attrs["geo_lon"], 64)
	hasGeo := err1 == nil && err2 == nil && (lat != 0 || lon != 0)
	if country == "" && !hasGeo {
		return Detection{}, false
	}
	user := schema.NormalizeUser(ev.User)
	key := ev.TenantID + "|" + user
	a.mu.Lock()
	defer a.mu.Unlock()
	prev := a.travel[key]
	cur := &travelState{country: country, lat: lat, lon: lon, hasGeo: hasGeo, ip: ev.SrcIP, at: ev.Timestamp}
	if prev == nil || ev.Timestamp.Before(prev.at) {
		if prev == nil && len(a.travel) < a.MaxKeys {
			a.travel[key] = cur
		}
		return Detection{}, false
	}
	a.travel[key] = cur
	dt := ev.Timestamp.Sub(prev.at)
	if prev.ip == ev.SrcIP || dt > 24*time.Hour {
		return Detection{}, false
	}
	var reason string
	sev := schema.SevMedium
	switch {
	case hasGeo && prev.hasGeo:
		km := haversine(prev.lat, prev.lon, lat, lon)
		if km < 500 {
			return Detection{}, false
		}
		speed := km / math.Max(dt.Hours(), 1.0/60)
		if speed < a.TravelMaxKmh {
			return Detection{}, false
		}
		reason = fmt.Sprintf("%.0f km in %s (≈%.0f km/h)", km, dt.Round(time.Minute), speed)
		sev = schema.SevHigh
	case country != "" && prev.country != "" && !strings.EqualFold(country, prev.country) && dt < 2*time.Hour:
		reason = fmt.Sprintf("%s → %s within %s", prev.country, country, dt.Round(time.Minute))
	default:
		return Detection{}, false
	}
	if !a.cooled("travel|"+key, ev.Timestamp, 6*time.Hour) {
		return Detection{}, false
	}
	d := Detection{
		TenantID: ev.TenantID, RuleID: "ueba-impossible-travel", RuleName: "Impossible travel",
		Title:       fmt.Sprintf("Impossible travel for %s: %s", ev.User, reason),
		Description: fmt.Sprintf("Successful sign-ins from %s and %s are too far apart for the time between them. Possible credential theft or session hijack; verify with the user and review MFA.", prev.ip, ev.SrcIP),
		Severity:    sev, Source: "ueba", Tactics: []string{"initial-access", "credential-access"}, Techniques: []string{"T1078"},
		Entities: map[string][]string{}, GroupKey: "ueba-travel|" + key, Dedup: 6 * time.Hour, Time: ev.Timestamp,
		Events: []schema.Event{evidenceCopy(ev)},
	}
	addEntity(d.Entities, "user", ev.User)
	addEntity(d.Entities, "ip", prev.ip)
	addEntity(d.Entities, "ip", ev.SrcIP)
	return d, true
}

// vendorDetection promotes third-party security alerts (EDR/MDR/email) into Logged alerts.
func vendorDetection(ev *schema.Event) Detection {
	title := firstNonEmpty(ev.Signature, ev.Message, "Security alert")
	switch {
	case ev.Host != "" && !strings.Contains(title, ev.Host):
		title += " on " + ev.Host
	case ev.Host == "" && ev.User != "" && !strings.Contains(title, ev.User):
		title += " for " + ev.User
	}
	d := Detection{
		TenantID: ev.TenantID, RuleID: "vendor-" + ev.SourceType, RuleName: vendorName(ev) + " detection",
		Title: title, Description: ev.Message, Severity: ev.Severity, Source: "vendor:" + ev.SourceType, Time: ev.Timestamp,
		Entities: map[string][]string{}, Dedup: 24 * time.Hour, Events: []schema.Event{evidenceCopy(ev)},
	}
	if t := ev.Attrs["mitre_tactic"]; t != "" {
		for _, x := range strings.Split(t, ",") {
			d.Tactics = append(d.Tactics, strings.ToLower(strings.ReplaceAll(strings.TrimSpace(x), " ", "-")))
		}
	}
	if t := ev.Attrs["mitre_technique"]; t != "" {
		for _, x := range strings.Split(t, ",") {
			d.Techniques = append(d.Techniques, strings.ToUpper(strings.TrimSpace(x)))
		}
	}
	for k, vs := range ev.Entities() {
		for _, v := range vs {
			addEntity(d.Entities, k, v)
		}
	}
	// Keep distinct vendor alerts distinct; repeats of the same vendor alert id merge.
	d.GroupKey = d.RuleID + "|" + firstNonEmpty(ev.Attrs["alert_id"], ev.SignatureID, ev.ID)
	return d
}

func vendorName(ev *schema.Event) string {
	if ev.Vendor != "" {
		return ev.Vendor
	}
	return ev.SourceType
}

func (a *Analytics) gc(now time.Time) {
	a.mu.Lock()
	defer a.mu.Unlock()
	for k, st := range a.beacons {
		if now.Sub(st.last) > 3*time.Hour {
			delete(a.beacons, k)
		}
	}
	for k, st := range a.exfil {
		if now.Sub(st.last) > 48*time.Hour {
			delete(a.exfil, k)
		}
	}
	for k, st := range a.travel {
		if now.Sub(st.at) > 48*time.Hour {
			delete(a.travel, k)
		}
	}
	for k, t := range a.cooldown {
		if now.Sub(t) > 24*time.Hour {
			delete(a.cooldown, k)
		}
	}
}

func meanStd(xs []float64) (float64, float64) {
	if len(xs) == 0 {
		return 0, 0
	}
	var s float64
	for _, x := range xs {
		s += x
	}
	m := s / float64(len(xs))
	var v float64
	for _, x := range xs {
		v += (x - m) * (x - m)
	}
	return m, math.Sqrt(v / float64(len(xs)))
}

func haversine(lat1, lon1, lat2, lon2 float64) float64 {
	const r = 6371.0
	p1, p2 := lat1*math.Pi/180, lat2*math.Pi/180
	dp, dl := (lat2-lat1)*math.Pi/180, (lon2-lon1)*math.Pi/180
	h := math.Sin(dp/2)*math.Sin(dp/2) + math.Cos(p1)*math.Cos(p2)*math.Sin(dl/2)*math.Sin(dl/2)
	return 2 * r * math.Asin(math.Sqrt(h))
}

func humanBytes(b uint64) string {
	const unit = 1024
	if b < unit {
		return strconv.FormatUint(b, 10) + " B"
	}
	div, exp := uint64(unit), 0
	for n := b / unit; n >= unit; n /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %ciB", float64(b)/float64(div), "KMGTPE"[exp])
}

// ---------------------------------------------------------------------------
// DNS features (used by ingest enrichment so rules can use attrs.dns_*)

// DNSFeatures returns the registrable base domain (naive eTLD+1 with common
// two-level suffixes), the longest label length and the Shannon entropy of
// the subdomain part.
func DNSFeatures(domain string) (base string, maxLabel int, entropy float64) {
	d := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(domain)), ".")
	if d == "" || net.ParseIP(d) != nil {
		return "", 0, 0
	}
	labels := strings.Split(d, ".")
	n := 2
	if len(labels) >= 3 {
		sl := labels[len(labels)-2] + "." + labels[len(labels)-1]
		switch sl {
		case "co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "net.au", "org.au", "co.nz", "co.jp", "com.br", "com.mx", "co.za", "co.in", "com.cn":
			n = 3
		}
	}
	if len(labels) <= n {
		return d, longest(labels), 0
	}
	base = strings.Join(labels[len(labels)-n:], ".")
	sub := strings.Join(labels[:len(labels)-n], "")
	return base, longest(labels[:len(labels)-n]), shannon(sub)
}

func longest(ls []string) int {
	m := 0
	for _, l := range ls {
		m = max(m, len(l))
	}
	return m
}

func shannon(s string) float64 {
	if s == "" {
		return 0
	}
	var freq [256]int
	for i := 0; i < len(s); i++ {
		freq[s[i]]++
	}
	var h float64
	n := float64(len(s))
	for _, c := range freq {
		if c > 0 {
			p := float64(c) / n
			h -= p * math.Log2(p)
		}
	}
	return h
}
