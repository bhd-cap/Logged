package demo

import (
	"context"
	"fmt"
	"net"
	"strings"

	"github.com/bhd-cap/logged/internal/enrich"
)

// Demo answers for IP lookups: who owns an address and what DNS calls it.
// The demo makes no registry or DNS queries. The well-known services it
// talks to get their real owners; the attacker addresses (documentation
// ranges) get fictional hosting providers.

var demoOwners = map[string]enrich.Owner{
	"Microsoft 365":     {Org: "Microsoft Corporation", NetName: "MSFT", Country: "US", Registry: "arin", AbuseEmail: "abuse@microsoft.com"},
	"Exchange Online":   {Org: "Microsoft Corporation", NetName: "MSFT", Country: "US", Registry: "arin", AbuseEmail: "abuse@microsoft.com"},
	"Azure":             {Org: "Microsoft Corporation", NetName: "MSFT", Country: "US", Registry: "arin", AbuseEmail: "abuse@microsoft.com"},
	"Azure UK":          {Org: "Microsoft Limited", NetName: "MICROSOFT-UK", Country: "GB", Registry: "ripe", AbuseEmail: "abuse@microsoft.com"},
	"Google":            {Org: "Google LLC", NetName: "GOOGLE", Country: "US", Registry: "arin", AbuseEmail: "network-abuse@google.com"},
	"Google Cloud":      {Org: "Google LLC", NetName: "GOOGLE-CLOUD", Country: "US", Registry: "arin", AbuseEmail: "google-cloud-compliance@google.com"},
	"DNS":               {Org: "Google LLC", NetName: "GOGL", Country: "US", Registry: "arin", AbuseEmail: "network-abuse@google.com"},
	"Cloudflare":        {Org: "Cloudflare, Inc.", NetName: "CLOUDFLARENET", Country: "US", Registry: "arin", AbuseEmail: "abuse@cloudflare.com"},
	"Fastly":            {Org: "Fastly, Inc.", NetName: "SKYCA-3", Country: "US", Registry: "arin", AbuseEmail: "abuse@fastly.com"},
	"Amazon S3":         {Org: "Amazon Technologies Inc.", NetName: "AMAZON-2011L", Country: "US", Registry: "arin", AbuseEmail: "trustandsafety@support.aws.com"},
	"Amazon CloudFront": {Org: "Amazon.com, Inc.", NetName: "AMAZON-CF", Country: "US", Registry: "arin", AbuseEmail: "trustandsafety@support.aws.com"},
	"Amazon":            {Org: "Amazon.com, Inc.", NetName: "AMAZON-CF", Country: "US", Registry: "arin", AbuseEmail: "trustandsafety@support.aws.com"},
	"Akamai":            {Org: "Akamai Technologies, Inc.", NetName: "AKAMAI", Country: "US", Registry: "arin", AbuseEmail: "abuse@akamai.com"},
	"GitHub":            {Org: "GitHub, Inc.", NetName: "GITHUB", Country: "US", Registry: "arin", AbuseEmail: "abuse@github.com"},
	"Meta":              {Org: "Meta Platforms Ireland Limited", NetName: "FACEBOOK", Country: "IE", Registry: "ripe", AbuseEmail: "domain@fb.com"},
	"Hosting":           {Org: "Example Hosting GmbH (demo)", NetName: "EXAMPLE-HOSTING-DE", Country: "DE", Registry: "ripe", AbuseEmail: "abuse@hosting.example"},
}

// Fictional providers for the attacker addresses, by country.
var hostileOwners = map[string]enrich.Owner{
	"RU": {Org: "Volga Bulletproof VPS LLC (demo)", NetName: "VOLGA-VPS-NET", Registry: "ripe", AbuseEmail: "abuse@volga-vps.example"},
	"CN": {Org: "Eastgate Cloud Hosting Co. (demo)", NetName: "EASTGATE-HOSTING", Registry: "apnic", AbuseEmail: "abuse@eastgate.example"},
	"NG": {Org: "Lagos Fibre Broadband Ltd (demo)", NetName: "LFB-RESIDENTIAL", Registry: "afrinic", AbuseEmail: "abuse@lfb.example"},
	"BR": {Org: "Paulista Telecom S.A. (demo)", NetName: "PAULISTA-DSL", Registry: "lacnic", AbuseEmail: "abuse@paulista.example"},
	"IR": {Org: "Caspian Data Hosting (demo)", NetName: "CASPIAN-HOSTING", Registry: "ripe", AbuseEmail: "abuse@caspian.example"},
	"KP": {Org: "Example Bulletproof Hosting (demo)", NetName: "BPH-NET", Registry: "apnic", AbuseEmail: ""},
	"VN": {Org: "Mekong VPS Hosting (demo)", NetName: "MEKONG-VPS", Registry: "apnic", AbuseEmail: "abuse@mekong.example"},
	"RO": {Org: "Carpathia Servers SRL – hosting (demo)", NetName: "CARPATHIA-HOSTING", Registry: "ripe", AbuseEmail: "abuse@carpathia.example"},
	"IN": {Org: "Deccan Mobile Networks (demo)", NetName: "DECCAN-MOBILE", Registry: "apnic", AbuseEmail: "abuse@deccan.example"},
	"UA": {Org: "Dnipro Hosting LLC (demo)", NetName: "DNIPRO-HOSTING", Registry: "ripe", AbuseEmail: "abuse@dnipro.example"},
	"US": {Org: "Example Residential ISP (demo)", NetName: "EXAMPLE-RESI", Registry: "arin", AbuseEmail: "abuse@isp.example"},
}

// OwnerOf answers owner lookups in the demo.
func OwnerOf(_ context.Context, ip string) (*enrich.Owner, error) {
	if net.ParseIP(ip) == nil {
		return nil, fmt.Errorf("not an IP address: %q", ip)
	}
	if enrich.Private(ip) {
		return nil, nil
	}
	for _, b := range benign {
		if b.ip == ip {
			o := demoOwners[b.app]
			o.Range = rangeOf(ip, 16)
			o.Link = "https://rdap.example/ip/" + ip
			return &o, nil
		}
	}
	country := GeoLookup(ip)
	if ip == c2IP {
		country = "RU"
	}
	o, ok := hostileOwners[country]
	if !ok {
		o = hostileOwners["US"]
	}
	o.Country = firstNonEmpty(country, "US")
	o.Range = rangeOf(ip, 24)
	o.Link = "https://rdap.example/ip/" + ip
	return &o, nil
}

// PublicNames answers public reverse-DNS lookups in the demo.
func PublicNames(_ context.Context, ip string) []string {
	for _, b := range benign {
		if b.ip == ip {
			return []string{b.domain}
		}
	}
	switch ip {
	case c2IP:
		return []string{"vps-" + strings.ReplaceAll(ip, ".", "-") + ".volga-vps.example"}
	case exfilIP:
		return []string{"srv" + ip[strings.LastIndexByte(ip, '.')+1:] + ".carpathia.example"}
	}
	return nil
}

// InternalNames answers a client's own reverse DNS in the demo: the names
// of the hosts the generator gives those addresses.
func InternalNames(_ context.Context, tenant string, ips []string) map[string][]string {
	out := map[string][]string{}
	for i := range Tenants {
		t := &Tenants[i]
		if t.ID != tenant {
			continue
		}
		byIP := map[string]string{}
		for _, h := range append(append([]string{}, t.Workstations...), t.Servers...) {
			byIP[hostAddr(t, h)] = strings.ToLower(h) + "." + t.Domain
		}
		for _, ip := range ips {
			if n, ok := byIP[ip]; ok {
				out[ip] = []string{n}
			}
		}
	}
	return out
}

// hostAddr is the address the generator gives a host (see Generator.hostIP).
func hostAddr(t *Tenant, host string) string {
	h := 0
	for _, c := range host {
		h = h*31 + int(c)
	}
	if h < 0 {
		h = -h
	}
	subnet := 2
	for _, s := range t.Servers {
		if s == host {
			subnet = 1
		}
	}
	return fmt.Sprintf("%s.%d.%d", t.Net, subnet, 10+h%200)
}

func rangeOf(ip string, bits int) string {
	p := net.ParseIP(ip).To4()
	if p == nil {
		return ""
	}
	n := &net.IPNet{IP: p.Mask(net.CIDRMask(bits, 32)), Mask: net.CIDRMask(bits, 32)}
	return n.String()
}
