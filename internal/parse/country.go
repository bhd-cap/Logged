package parse

import "strings"

// countryISO maps common country names (as logged by FortiGate, Palo Alto, Check Point)
// to ISO 3166-1 alpha-2 codes so geo views can merge sources.
var countryISO = map[string]string{
	"united states": "US", "united states of america": "US", "usa": "US", "canada": "CA", "mexico": "MX", "brazil": "BR",
	"argentina": "AR", "chile": "CL", "colombia": "CO", "peru": "PE", "venezuela": "VE", "united kingdom": "GB",
	"great britain": "GB", "ireland": "IE", "france": "FR", "germany": "DE", "netherlands": "NL", "belgium": "BE",
	"luxembourg": "LU", "switzerland": "CH", "austria": "AT", "italy": "IT", "spain": "ES", "portugal": "PT",
	"sweden": "SE", "norway": "NO", "denmark": "DK", "finland": "FI", "iceland": "IS", "poland": "PL",
	"czech republic": "CZ", "czechia": "CZ", "slovakia": "SK", "hungary": "HU", "romania": "RO", "bulgaria": "BG",
	"greece": "GR", "turkey": "TR", "türkiye": "TR", "ukraine": "UA", "russian federation": "RU", "russia": "RU",
	"belarus": "BY", "moldova": "MD", "lithuania": "LT", "latvia": "LV", "estonia": "EE", "serbia": "RS",
	"croatia": "HR", "slovenia": "SI", "israel": "IL", "iran": "IR", "iran, islamic republic of": "IR", "iraq": "IQ",
	"saudi arabia": "SA", "united arab emirates": "AE", "qatar": "QA", "egypt": "EG", "nigeria": "NG",
	"south africa": "ZA", "kenya": "KE", "morocco": "MA", "algeria": "DZ", "india": "IN", "pakistan": "PK",
	"bangladesh": "BD", "china": "CN", "hong kong": "HK", "taiwan": "TW", "japan": "JP", "korea, republic of": "KR",
	"south korea": "KR", "republic of korea": "KR", "korea, democratic people's republic of": "KP", "north korea": "KP",
	"singapore": "SG", "malaysia": "MY", "indonesia": "ID", "thailand": "TH", "vietnam": "VN", "viet nam": "VN",
	"philippines": "PH", "australia": "AU", "new zealand": "NZ", "kazakhstan": "KZ", "seychelles": "SC", "panama": "PA",
}

// NormalizeCountry returns an ISO2 code for a name or code ("" when unknown/reserved).
func NormalizeCountry(c string) string {
	c = strings.TrimSpace(c)
	switch strings.ToLower(c) {
	case "", "reserved", "n/a", "-", "unknown", "private", "10.0.0.0-10.255.255.255", "172.16.0.0-172.31.255.255", "192.168.0.0-192.168.255.255":
		return ""
	}
	if len(c) == 2 {
		return strings.ToUpper(c)
	}
	if iso, ok := countryISO[strings.ToLower(c)]; ok {
		return iso
	}
	if strings.Contains(c, "-") && strings.Count(c, ".") >= 6 { // PAN-OS private range labels
		return ""
	}
	return c
}
