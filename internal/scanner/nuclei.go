package scanner

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"os/exec"
	"strconv"
	"strings"
)

// Template tags never run: anything that can disrupt a service or tries passwords.
const nucleiExcludeTags = "dos,intrusive,fuzz,fuzzing,bruteforce,brute-force,default-login,network-dos"

// runNuclei scans every discovered web service with Nuclei and adds its
// matches to the hosts. Requires the nuclei binary on the collector host.
func runNuclei(ctx context.Context, cfg NucleiConfig, rate int, res *Result) error {
	bin := cfg.Path
	if bin == "" {
		bin = "nuclei"
	}
	path, err := exec.LookPath(bin)
	if err != nil {
		return fmt.Errorf("binary %q not found on the collector host", bin)
	}
	var urls []string
	for _, h := range res.Hosts {
		for _, s := range h.Services {
			if s.Name == "http" || s.Name == "https" || s.Name == "elasticsearch" || s.Name == "docker" {
				scheme := "http"
				if s.TLS != nil {
					scheme = "https"
				}
				urls = append(urls, scheme+"://"+net.JoinHostPort(h.IP, strconv.Itoa(s.Port)))
			}
		}
	}
	if len(urls) == 0 {
		return nil
	}
	f, err := os.CreateTemp("", "logged-nuclei-*.txt")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err := f.WriteString(strings.Join(urls, "\n") + "\n"); err != nil {
		f.Close()
		return err
	}
	f.Close()
	sev := cfg.Severity
	if sev == "" {
		sev = "medium,high,critical"
	}
	args := []string{"-l", f.Name(), "-jsonl", "-silent", "-no-color", "-severity", sev, "-etags", nucleiExcludeTags,
		"-rate-limit", strconv.Itoa(max(1, min(rate, 150))), "-timeout", "5", "-retries", "1",
		"-disable-update-check", "-no-interactsh"}
	cmd := exec.CommandContext(ctx, path, args...)
	out, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	var stderr strings.Builder
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		return err
	}
	hits := parseNuclei(out)
	werr := cmd.Wait()
	byIP := map[string]*Host{}
	for i := range res.Hosts {
		byIP[res.Hosts[i].IP] = &res.Hosts[i]
	}
	for _, f := range hits {
		if h := byIP[f.ip]; h != nil {
			h.Findings = append(h.Findings, f.Finding)
		}
	}
	if werr != nil && ctx.Err() == nil && len(hits) == 0 {
		msg := strings.TrimSpace(stderr.String())
		if len(msg) > 300 {
			msg = msg[len(msg)-300:]
		}
		return errors.New(strings.TrimSpace(werr.Error() + " " + msg))
	}
	return nil
}

type nucleiHit struct {
	Finding
	ip string
}

func parseNuclei(r interface{ Read([]byte) (int, error) }) []nucleiHit {
	var out []nucleiHit
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64<<10), 4<<20)
	for sc.Scan() {
		var m struct {
			TemplateID string `json:"template-id"`
			Info       struct {
				Name           string `json:"name"`
				Severity       string `json:"severity"`
				Description    string `json:"description"`
				Remediation    string `json:"remediation"`
				Classification struct {
					CVE []string `json:"cve-id"`
				} `json:"classification"`
			} `json:"info"`
			Host      string `json:"host"`
			MatchedAt string `json:"matched-at"`
			IP        string `json:"ip"`
			Port      string `json:"port"`
		}
		if json.Unmarshal(sc.Bytes(), &m) != nil || m.TemplateID == "" {
			continue
		}
		ip, port := m.IP, 0
		if u, err := url.Parse(m.Host); err == nil && u.Host != "" {
			if ip == "" {
				ip = u.Hostname()
			}
			port, _ = strconv.Atoi(u.Port())
		}
		if p, err := strconv.Atoi(m.Port); err == nil {
			port = p
		}
		var cves []string
		for _, c := range m.Info.Classification.CVE {
			if c = strings.ToUpper(strings.TrimSpace(c)); strings.HasPrefix(c, "CVE-") {
				cves = append(cves, c)
			}
		}
		out = append(out, nucleiHit{ip: ip, Finding: Finding{Check: "nuclei:" + m.TemplateID, Title: truncate(m.Info.Name, 200),
			Severity: nucleiSeverity(m.Info.Severity), Port: port, Proto: "tcp", Evidence: truncate("Matched at "+m.MatchedAt, 300),
			Solution: truncate(m.Info.Remediation, 600), CVEs: cves}})
	}
	return out
}

func nucleiSeverity(s string) uint8 {
	switch strings.ToLower(s) {
	case "critical":
		return SevCritical
	case "high":
		return SevHigh
	case "medium":
		return SevMedium
	case "low":
		return SevLow
	}
	return SevInfo
}
