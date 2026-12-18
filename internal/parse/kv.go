package parse

import (
	"strconv"
	"strings"
)

// ParseKV parses `k=v k2="v two" k3='v3'` pairs (Fortinet, SonicWall, Meraki, Sophos...).
// Values without quotes end at the next space. Keys are lower-cased.
func ParseKV(s string) map[string]string {
	out := make(map[string]string, 24)
	i := 0
	n := len(s)
	for i < n {
		for i < n && (s[i] == ' ' || s[i] == ',' || s[i] == ';' || s[i] == '\t') {
			i++
		}
		ks := i
		for i < n && s[i] != '=' && s[i] != ' ' {
			i++
		}
		if i >= n || s[i] != '=' {
			// not a pair: skip the word
			for i < n && s[i] != ' ' {
				i++
			}
			continue
		}
		key := strings.ToLower(s[ks:i])
		i++ // '='
		var val string
		if i < n && (s[i] == '"' || s[i] == '\'') {
			q := s[i]
			i++
			var b strings.Builder
			for i < n && s[i] != q {
				if s[i] == '\\' && i+1 < n {
					i++
				}
				b.WriteByte(s[i])
				i++
			}
			i++
			val = b.String()
		} else {
			vs := i
			for i < n && s[i] != ' ' && s[i] != '\t' {
				i++
			}
			val = s[vs:i]
		}
		if key != "" {
			out[key] = val
		}
	}
	return out
}

// ParseCheckPointKV parses Check Point Log Exporter "syslog" format fields:
// `[action:"Drop"; flags:"7263232"; ifdir:"inbound"; ...]` (brackets optional).
func ParseCheckPointKV(s string) map[string]string {
	s = strings.TrimSpace(s)
	s = strings.TrimPrefix(s, "[")
	s = strings.TrimSuffix(s, "]")
	out := make(map[string]string, 32)
	i, n := 0, len(s)
	for i < n {
		for i < n && (s[i] == ' ' || s[i] == ';') {
			i++
		}
		ks := i
		for i < n && s[i] != ':' && s[i] != '=' {
			i++
		}
		if i >= n {
			break
		}
		key := strings.ToLower(strings.TrimSpace(s[ks:i]))
		i++
		var val string
		if i < n && s[i] == '"' {
			i++
			var b strings.Builder
			for i < n && s[i] != '"' {
				if s[i] == '\\' && i+1 < n {
					i++
				}
				b.WriteByte(s[i])
				i++
			}
			i++
			val = b.String()
		} else {
			vs := i
			for i < n && s[i] != ';' {
				i++
			}
			val = strings.TrimSpace(s[vs:i])
		}
		if key != "" {
			out[key] = val
		}
	}
	return out
}

// CEF holds a parsed ArcSight Common Event Format record.
type CEF struct {
	Version     string
	Vendor      string
	Product     string
	DevVersion  string
	SignatureID string
	Name        string
	Severity    string
	Ext         map[string]string
}

// ParseCEF parses "CEF:0|Vendor|Product|Version|SigID|Name|Severity|k=v k2=v with spaces".
func ParseCEF(s string) (CEF, bool) {
	i := strings.Index(s, "CEF:")
	if i < 0 {
		return CEF{}, false
	}
	s = s[i+4:]
	parts := make([]string, 0, 8)
	var b strings.Builder
	j := 0
	for j < len(s) && len(parts) < 7 {
		c := s[j]
		if c == '\\' && j+1 < len(s) && (s[j+1] == '|' || s[j+1] == '\\') {
			b.WriteByte(s[j+1])
			j += 2
			continue
		}
		if c == '|' {
			parts = append(parts, b.String())
			b.Reset()
			j++
			continue
		}
		b.WriteByte(c)
		j++
	}
	if len(parts) < 7 {
		return CEF{}, false
	}
	c := CEF{Version: parts[0], Vendor: parts[1], Product: parts[2], DevVersion: parts[3],
		SignatureID: parts[4], Name: parts[5], Severity: parts[6]}
	c.Ext = parseCEFExt(s[j:])
	return c, true
}

// parseCEFExt handles values containing spaces: a new key starts at " key=".
func parseCEFExt(s string) map[string]string {
	out := make(map[string]string, 32)
	type kpos struct {
		key    string
		ks, vs int
	}
	var keys []kpos
	n := len(s)
	i := 0
	for i < n {
		// find '=' not escaped
		if s[i] == '=' && (i == 0 || s[i-1] != '\\') {
			// walk back to key start
			k := i - 1
			for k >= 0 && isKeyChar(s[k]) {
				k--
			}
			ks := k + 1
			if ks < i && (ks == 0 || s[ks-1] == ' ') {
				keys = append(keys, kpos{s[ks:i], ks, i + 1})
			}
		}
		i++
	}
	for idx, k := range keys {
		end := n
		if idx+1 < len(keys) {
			end = keys[idx+1].ks - 1
		}
		if end < k.vs {
			end = k.vs
		}
		v := s[k.vs:end]
		v = strings.NewReplacer(`\=`, "=", `\\`, `\`, `\n`, "\n", `\r`, "").Replace(v)
		out[k.key] = strings.TrimRight(v, " ")
	}
	// Apply CEF custom labels: cs1Label=Rule cs1=Allow-All  =>  Rule=Allow-All
	for k, label := range out {
		if strings.HasSuffix(k, "Label") {
			base := strings.TrimSuffix(k, "Label")
			if v, ok := out[base]; ok && label != "" {
				out[strings.ReplaceAll(strings.ToLower(label), " ", "_")] = v
			}
		}
	}
	return out
}

func isKeyChar(c byte) bool {
	return c == '_' || c == '.' || c == '-' || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
}

// LEEF holds a parsed IBM LEEF 1.0/2.0 record.
type LEEF struct {
	Version string
	Vendor  string
	Product string
	DevVer  string
	EventID string
	Attrs   map[string]string
}

// ParseLEEF parses "LEEF:1.0|Vendor|Product|Version|EventID|k=v<TAB>k=v" and LEEF:2.0 with delimiter.
func ParseLEEF(s string) (LEEF, bool) {
	i := strings.Index(s, "LEEF:")
	if i < 0 {
		return LEEF{}, false
	}
	s = s[i+5:]
	parts := strings.SplitN(s, "|", 7)
	if len(parts) < 6 {
		return LEEF{}, false
	}
	l := LEEF{Version: parts[0], Vendor: parts[1], Product: parts[2], DevVer: parts[3], EventID: parts[4]}
	delim := "\t"
	body := parts[5]
	if strings.HasPrefix(l.Version, "2") && len(parts) == 7 {
		d := parts[5]
		switch {
		case strings.HasPrefix(d, "x") || strings.HasPrefix(d, "0x"):
			if v, err := strconv.ParseUint(strings.TrimPrefix(strings.TrimPrefix(d, "0"), "x"), 16, 8); err == nil {
				delim = string(rune(v))
			}
		case d != "":
			delim = d
		}
		body = parts[6]
	} else if len(parts) == 7 {
		body = parts[5] + "|" + parts[6]
	}
	l.Attrs = make(map[string]string, 24)
	for _, kv := range strings.Split(body, delim) {
		if k, v, ok := strings.Cut(kv, "="); ok {
			l.Attrs[strings.TrimSpace(k)] = v
		}
	}
	return l, true
}
