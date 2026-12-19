// Package geo enriches public IPs with country/city/coordinates from a
// MaxMind-format database (GeoLite2-City or GeoLite2-Country .mmdb).
package geo

import (
	"net"
	"sync"

	"github.com/oschwald/maxminddb-golang"
)

// Location is the lookup result.
type Location struct {
	Country string // ISO code
	City    string
	Lat     float64
	Lon     float64
	HasGeo  bool
}

// DB is a concurrency-safe GeoIP reader with a small cache.
type DB struct {
	r     *maxminddb.Reader
	mu    sync.RWMutex
	cache map[string]Location
}

// Open loads an .mmdb file.
func Open(path string) (*DB, error) {
	r, err := maxminddb.Open(path)
	if err != nil {
		return nil, err
	}
	return &DB{r: r, cache: make(map[string]Location, 4096)}, nil
}

type record struct {
	Country struct {
		ISOCode string `maxminddb:"iso_code"`
	} `maxminddb:"country"`
	City struct {
		Names map[string]string `maxminddb:"names"`
	} `maxminddb:"city"`
	Location struct {
		Lat float64 `maxminddb:"latitude"`
		Lon float64 `maxminddb:"longitude"`
	} `maxminddb:"location"`
}

// Lookup resolves an IP string. Private/invalid IPs return ok=false.
func (d *DB) Lookup(ip string) (Location, bool) {
	if d == nil {
		return Location{}, false
	}
	d.mu.RLock()
	l, ok := d.cache[ip]
	d.mu.RUnlock()
	if ok {
		return l, l.Country != ""
	}
	p := net.ParseIP(ip)
	if p == nil {
		return Location{}, false
	}
	var rec record
	if err := d.r.Lookup(p, &rec); err != nil {
		return Location{}, false
	}
	l = Location{Country: rec.Country.ISOCode, City: rec.City.Names["en"], Lat: rec.Location.Lat, Lon: rec.Location.Lon,
		HasGeo: rec.Location.Lat != 0 || rec.Location.Lon != 0}
	d.mu.Lock()
	if len(d.cache) > 200_000 {
		d.cache = make(map[string]Location, 4096)
	}
	d.cache[ip] = l
	d.mu.Unlock()
	return l, l.Country != ""
}

// Close releases the database.
func (d *DB) Close() error {
	if d == nil {
		return nil
	}
	return d.r.Close()
}
