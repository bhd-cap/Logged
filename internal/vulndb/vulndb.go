// Package vulndb matches exact product versions (CPE names) to CVEs.
//
// It queries a CVEDB-compatible API (default: Shodan's free CVEDB, which
// mirrors NVD and adds EPSS and CISA KEV flags) by CPE 2.3 name. Lookups are
// cached in memory and paced, so a scan with hundreds of identical services
// costs one request per distinct version.
package vulndb

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"
)

// CVE is one vulnerability affecting a CPE.
type CVE struct {
	ID         string   `json:"cve_id"`
	Summary    string   `json:"summary"`
	CVSS       float64  `json:"cvss"`
	EPSS       float64  `json:"epss"`
	KEV        bool     `json:"kev"`
	Published  string   `json:"published_time"`
	References []string `json:"references"`
}

// Client looks CVEs up by CPE.
type Client struct {
	BaseURL   string        // default https://cvedb.shodan.io
	HTTP      *http.Client  // default 20s timeout
	TTL       time.Duration // cache lifetime for a hit (default 24h)
	MissTTL   time.Duration // for "no CVEs" (default 6h)
	Gap       time.Duration // minimum time between requests (default 250ms)
	MaxPerCPE int           // keep the worst N per CPE (default 200)

	mu    sync.Mutex
	cache map[string]entry
	next  time.Time
}

type entry struct {
	cves    []CVE
	expires time.Time
}

// New returns a client for baseURL ("" = Shodan CVEDB).
func New(baseURL string) *Client {
	if baseURL == "" {
		baseURL = "https://cvedb.shodan.io"
	}
	return &Client{BaseURL: strings.TrimRight(baseURL, "/"), HTTP: &http.Client{Timeout: 20 * time.Second},
		TTL: 24 * time.Hour, MissTTL: 6 * time.Hour, Gap: 250 * time.Millisecond, MaxPerCPE: 200, cache: map[string]entry{}}
}

// Lookup returns CVEs for an exact CPE, worst first (KEV, then CVSS, then EPSS).
func (c *Client) Lookup(ctx context.Context, cpe string) ([]CVE, error) {
	if !strings.HasPrefix(cpe, "cpe:2.3:") || strings.Count(cpe, ":") < 5 {
		return nil, fmt.Errorf("vulndb: %q is not a versioned CPE 2.3 name", cpe)
	}
	c.mu.Lock()
	if e, ok := c.cache[cpe]; ok && time.Now().Before(e.expires) {
		c.mu.Unlock()
		return e.cves, nil
	}
	wait := time.Until(c.next)
	c.next = time.Now().Add(max(wait, 0) + c.Gap)
	c.mu.Unlock()
	if wait > 0 {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(wait):
		}
	}
	q := url.Values{"cpe23": {cpe}, "limit": {"1000"}}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.BaseURL+"/cves?"+q.Encode(), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "logged-vulndb/1.0")
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	var cves []CVE
	switch resp.StatusCode {
	case http.StatusOK:
		var body struct {
			CVEs []CVE `json:"cves"`
		}
		if err := json.NewDecoder(io.LimitReader(resp.Body, 32<<20)).Decode(&body); err != nil {
			return nil, fmt.Errorf("vulndb: bad response: %w", err)
		}
		cves = body.CVEs
	case http.StatusNotFound: // CVEDB answers 404 for a CPE with no CVEs
	default:
		return nil, fmt.Errorf("vulndb: HTTP %d for %s", resp.StatusCode, cpe)
	}
	sort.SliceStable(cves, func(i, j int) bool {
		a, b := cves[i], cves[j]
		if a.KEV != b.KEV {
			return a.KEV
		}
		if a.CVSS != b.CVSS {
			return a.CVSS > b.CVSS
		}
		return a.EPSS > b.EPSS
	})
	if c.MaxPerCPE > 0 && len(cves) > c.MaxPerCPE {
		cves = cves[:c.MaxPerCPE]
	}
	for i := range cves {
		if len(cves[i].References) > 5 {
			cves[i].References = cves[i].References[:5]
		}
	}
	ttl := c.TTL
	if len(cves) == 0 {
		ttl = c.MissTTL
	}
	c.mu.Lock()
	if len(c.cache) > 20000 {
		c.cache = map[string]entry{}
	}
	c.cache[cpe] = entry{cves: cves, expires: time.Now().Add(ttl)}
	c.mu.Unlock()
	return cves, nil
}
