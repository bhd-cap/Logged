package demo

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"hash/fnv"
	"math/rand/v2"
	"time"

	"github.com/bhd-cap/logged/internal/intelfeed"
)

// FeedItems stands in for threat-intel downloads in the demo: plausible
// threats and counts, with values from documentation ranges (192.0.2.0/24,
// 198.51.100.0/24, 203.0.113.0/24) and the .example domain.
func FeedItems(_ context.Context, f intelfeed.Feed, _ string) ([]intelfeed.Item, error) {
	h := fnv.New64a()
	h.Write([]byte(f.ID))
	r := rand.New(rand.NewPCG(h.Sum64(), 7))
	now := time.Now().UTC()
	ip := func() string {
		nets := []string{"192.0.2", "198.51.100", "203.0.113"}
		n := nets[r.IntN(3)]
		if n == "192.0.2" { // the low half is the clients' own offices and their users
			return fmt.Sprintf("%s.%d", n, 128+r.IntN(126))
		}
		return fmt.Sprintf("%s.%d", n, 2+r.IntN(250))
	}
	words := []string{"cdn", "update", "sync", "edge", "auth", "secure", "portal", "files", "static", "api", "login", "docs", "share", "mail", "invoice"}
	domain := func() string {
		return fmt.Sprintf("%s-%s%d.example", words[r.IntN(len(words))], words[r.IntN(len(words))], r.IntN(90)+10)
	}
	hash := func(seed string) string {
		s := sha256.Sum256([]byte(fmt.Sprintf("%s-%s-%d", f.ID, seed, r.Int())))
		return hex.EncodeToString(s[:])
	}
	ago := func(maxHours int) time.Time { return now.Add(-time.Duration(r.IntN(maxHours*60)) * time.Minute) }
	var items []intelfeed.Item
	add := func(threat string, n int, mk func() (string, string), sev uint8, maxHours int) {
		for i := 0; i < n; i++ {
			typ, v := mk()
			items = append(items, intelfeed.Item{Type: typ, Value: v, Threat: threat, Severity: sev, Confidence: 50 + 25*r.IntN(3), Seen: ago(maxHours)})
		}
	}
	mixed := func() (string, string) {
		switch r.IntN(3) {
		case 0:
			return "ip", ip()
		case 1:
			return "domain", domain()
		}
		return "url", "https://" + domain() + "/" + words[r.IntN(len(words))]
	}
	switch f.ID {
	case "threatfox":
		items = append(items,
			intelfeed.Item{Type: "ip", Value: c2IP, Threat: "Cobalt Strike", Severity: 4, Confidence: 100, Seen: now.Add(-3 * time.Hour)},
			intelfeed.Item{Type: "domain", Value: c2Domain, Threat: "Cobalt Strike", Severity: 4, Confidence: 100, Seen: now.Add(-3 * time.Hour)})
		add("Cobalt Strike", 40, mixed, 4, 72)
		add("AsyncRAT", 31, mixed, 4, 72)
		add("Lumma Stealer", 27, mixed, 4, 48)
		add("Remcos", 22, mixed, 4, 72)
		add("Sliver", 14, mixed, 4, 72)
		add("QakBot", 9, mixed, 4, 72)
		add("Havoc", 7, mixed, 4, 72)
		add("Unattributed malware", 6, mixed, 3, 72)
	case "urlhaus":
		bin := func() (string, string) {
			return "url", fmt.Sprintf("http://%s/bins/%s.%s", ip(), words[r.IntN(5)], []string{"arm7", "mips", "x86"}[r.IntN(3)])
		}
		web := func() (string, string) {
			return "url", "https://" + domain() + "/" + words[r.IntN(len(words))] + ".zip"
		}
		add("Mozi", 34, bin, 4, 72)
		add("Mirai", 21, bin, 4, 72)
		add("AgentTesla", 8, web, 4, 72)
		add("Formbook", 6, web, 4, 72)
		add("Malware download URL", 12, web, 4, 72)
	case "malwarebazaar":
		for th, n := range map[string]int{"AgentTesla": 14, "Lumma Stealer": 11, "RedLineStealer": 9, "XWorm": 6, "AsyncRAT": 5} {
			add(th, n, func() (string, string) { return "hash", hash(th) }, 4, 24)
		}
	case "feodo":
		add("QakBot", 6, func() (string, string) { return "ip", ip() }, 4, 24)
		add("Pikabot", 4, func() (string, string) { return "ip", ip() }, 4, 24)
		add("Emotet", 3, func() (string, string) { return "ip", ip() }, 4, 24)
	case "spamhaus-drop":
		items = append(items, intelfeed.Item{Type: "cidr", Value: "192.0.2.192/27"})
		for i := 0; i < 23; i++ {
			items = append(items, intelfeed.Item{Type: "cidr", Value: fmt.Sprintf("198.51.100.%d/29", i*8)})
		}
	case "tor-exits":
		for i := 0; i < 64; i++ {
			items = append(items, intelfeed.Item{Type: "ip", Value: fmt.Sprintf("203.0.113.%d", 130+i)})
		}
	case "openphish":
		add("Phishing site", 38, func() (string, string) {
			return "url", "https://" + []string{"m365", "docusign", "sharepoint", "payroll", "voicemail"}[r.IntN(5)] + "-" + domain() + "/"
		}, 3, 48)
	default:
		return nil, fmt.Errorf("%s isn't available in the demo", f.Name)
	}
	// run through the same cleaning as real feeds
	return intelfeed.Normalize(f, items), nil
}
