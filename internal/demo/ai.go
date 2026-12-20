package demo

import (
	"context"
	"encoding/json"
	"strings"

	"github.com/bhd-cap/logged/internal/ai"
)

// Assistant stands in for a language model in the demo, so the AI features
// can be tried without an API key. It fills a template from the incident
// data and maps a few common questions to queries; it is not a model.
type Assistant struct{}

func (Assistant) Name() string { return "Demo assistant (no model)" }

func (Assistant) Models(context.Context) ([]ai.Model, error) {
	return []ai.Model{{ID: "demo", Name: "Demo assistant"}}, nil
}

func (Assistant) Complete(_ context.Context, req ai.Request) (*ai.Response, error) {
	if req.JSON {
		q, why := demoQuery(req.Prompt)
		b, _ := json.Marshal(map[string]string{"query": q, "explanation": why})
		return &ai.Response{Text: string(b), Model: "demo"}, nil
	}
	return &ai.Response{Text: demoSummary(req.Prompt), Model: "demo"}, nil
}

func line(prompt, prefix string) string {
	for _, l := range strings.Split(prompt, "\n") {
		if strings.HasPrefix(l, prefix) {
			return strings.TrimSpace(strings.TrimPrefix(l, prefix))
		}
	}
	return ""
}

func demoSummary(p string) string {
	title := line(p, "Incident #")
	if i := strings.Index(title, ": "); i >= 0 {
		title = title[i+2:]
	}
	hosts, users, ips := line(p, "Entities (host): "), line(p, "Entities (user): "), line(p, "Entities (ip): ")
	var affected []string
	for _, x := range [][2]string{{"Hosts", hosts}, {"Users", users}, {"IP addresses", ips}} {
		if x[1] != "" {
			affected = append(affected, "- "+x[0]+": "+x[1])
		}
	}
	if len(affected) == 0 {
		affected = []string{"- See the incident's entities."}
	}
	alerts := 0
	if i := strings.Index(p, "Alerts (oldest first):\n"); i >= 0 {
		for _, l := range strings.Split(p[i:], "\n")[1:] {
			if !strings.HasPrefix(l, "- ") {
				break
			}
			alerts++
		}
	}
	tactics := firstNonEmptyStr(line(p, "Tactics: "), "not mapped")
	return "What happened\n" + firstNonEmptyStr(title, "Correlated activity") + ", built from " + itoa(alerts) + " alerts and evidence events.\n\n" +
		"Affected\n" + strings.Join(affected, "\n") + "\n\n" +
		"Assessment\nThis is the demo assistant: it fills a template and doesn't analyze. Connect Claude, OpenRouter or a local model under Settings, AI for a real assessment. ATT&CK tactics in the data: " + tactics + ".\n\n" +
		"Next steps\n- Review the timeline and evidence events.\n- Confirm with the client whether the activity was expected.\n- Contain affected hosts and reset affected accounts if it wasn't."
}

func firstNonEmptyStr(v ...string) string {
	for _, s := range v {
		if s != "" {
			return s
		}
	}
	return ""
}

func itoa(n int) string {
	b, _ := json.Marshal(n)
	return string(b)
}

// demoQuery maps a handful of everyday questions to queries.
func demoQuery(p string) (string, string) {
	q := strings.ToLower(line(p, "Question: "))
	switch {
	case strings.Contains(q, "fail") && (strings.Contains(q, "login") || strings.Contains(q, "sign")):
		return "category:authentication outcome:failure | stats count() by user, src_ip | sort -count | limit 20", "Failed sign-ins, counted by user and source address."
	case strings.Contains(q, "rdp"):
		return "dst_port:3389 action:allow | stats count() by src_ip, dst_ip | sort -count", "Allowed connections to Remote Desktop, by source and destination."
	case strings.Contains(q, "block") || strings.Contains(q, "denied") || strings.Contains(q, "deny"):
		return "action:deny | top 20 src_ip", "The addresses most often blocked."
	case strings.Contains(q, "dns"):
		return "category:dns | top 20 domain", "The most looked-up domains."
	case strings.Contains(q, "powershell"):
		return "process:*powershell* | fields ts, host, user, command_line", "PowerShell runs with their command lines."
	case strings.Contains(q, "upload") || strings.Contains(q, "exfil") || strings.Contains(q, "data out"):
		return "direction:outbound bytes_out>10000000 | stats sum(bytes_out) as out by src_ip, dst_ip | sort -out | limit 20", "The largest outbound transfers."
	case strings.Contains(q, "admin"):
		return "category:audit user:*admin* | fields ts, user, action, message", "Administrative actions by admin accounts."
	}
	words := strings.Fields(q)
	if len(words) > 3 {
		words = words[len(words)-3:]
	}
	return `"` + strings.Join(words, " ") + `"`, "The demo assistant knows only a few questions, so this searches the message text."
}
