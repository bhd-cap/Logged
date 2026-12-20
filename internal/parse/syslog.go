// Package parse turns raw log lines into normalized schema.Events.
package parse

import (
	"strconv"
	"strings"
	"time"
)

// Syslog is a decoded syslog envelope.
type Syslog struct {
	HasPRI   bool
	Facility int
	Severity int // syslog severity 0..7
	Time     time.Time
	HasTime  bool
	Hostname string
	AppName  string
	ProcID   string
	MsgID    string
	SD       string // RFC5424 structured data (raw), or Check Point "[k:"v"; ...]" block
	Message  string
	RFC5424  bool
}

var months = map[string]time.Month{
	"jan": 1, "feb": 2, "mar": 3, "apr": 4, "may": 5, "jun": 6,
	"jul": 7, "aug": 8, "sep": 9, "oct": 10, "nov": 11, "dec": 12,
}

// ParseSyslog decodes RFC5424, RFC3164 and the common vendor deviations.
// It never fails: unparseable input is returned as Message.
func ParseSyslog(line string, now time.Time, loc *time.Location) Syslog {
	if loc == nil {
		loc = time.UTC
	}
	var s Syslog
	rest := strings.TrimRight(line, "\r\n\x00")
	rest = strings.TrimLeft(rest, " \t")

	// <PRI>
	if len(rest) > 2 && rest[0] == '<' {
		if end := strings.IndexByte(rest[:min(len(rest), 6)], '>'); end > 1 {
			if pri, err := strconv.Atoi(rest[1:end]); err == nil && pri >= 0 && pri <= 191 {
				s.HasPRI = true
				s.Facility = pri / 8
				s.Severity = pri % 8
				rest = rest[end+1:]
			}
		}
	}

	// RFC5424: VERSION SP TIMESTAMP SP HOSTNAME SP APP-NAME SP PROCID SP MSGID SP SD [SP MSG]
	if len(rest) > 2 && rest[0] >= '1' && rest[0] <= '9' && rest[1] == ' ' {
		if parse5424(&s, rest[2:], now) {
			return s
		}
	}

	// Cisco IOS: "123: *Mar  1 00:00:00.000: %SYS-5-..." or "seq: host: ..."
	rest = stripCiscoSeq(rest)

	// RFC3164 and friends.
	if t, n, ok := parse3164Time(rest, now, loc); ok {
		s.Time, s.HasTime = t, true
		rest = strings.TrimLeft(rest[n:], " ")
		rest = strings.TrimPrefix(rest, ": ")
		// Hostname: next token unless it looks like a tag ("sshd[123]:", "%ASA-...", "kernel:")
		if tok, after, ok := cutToken(rest); ok && !looksLikeTag(tok) {
			s.Hostname = tok
			rest = after
		}
	}
	// TAG[PID]: MSG
	if tok, after, ok := cutToken(rest); ok && strings.HasSuffix(tok, ":") && len(tok) < 64 && !strings.Contains(tok, "=") {
		tag := strings.TrimSuffix(tok, ":")
		if i := strings.IndexByte(tag, '['); i > 0 && strings.HasSuffix(tag, "]") {
			s.ProcID = tag[i+1 : len(tag)-1]
			tag = tag[:i]
		}
		if !strings.HasPrefix(tag, "%") { // keep Cisco "%ASA-6-302013:" in the message
			s.AppName = tag
			rest = after
		}
	}
	s.Message = rest
	return s
}

func parse5424(s *Syslog, rest string, now time.Time) bool {
	fields := make([]string, 0, 5)
	r := rest
	for i := 0; i < 5; i++ {
		tok, after, ok := cutToken(r)
		if !ok {
			return false
		}
		fields = append(fields, tok)
		r = after
	}
	ts := fields[0]
	if ts != "-" {
		if t, err := time.Parse(time.RFC3339Nano, ts); err == nil {
			s.Time, s.HasTime = t, true
		} else if f, err := strconv.ParseFloat(ts, 64); err == nil && f > 1e9 { // Meraki epoch
			sec := int64(f)
			s.Time, s.HasTime = time.Unix(sec, int64((f-float64(sec))*1e9)), true
		} else {
			return false
		}
	}
	s.RFC5424 = true
	s.Hostname = dash(fields[1])
	s.AppName = dash(fields[2])
	// Meraki and a few others emit "<pri>1 <epoch> <host> <type> k=v k=v ..." which is
	// not real RFC5424: treat everything after the type as the message.
	if strings.Contains(fields[3], "=") || strings.Contains(fields[4], "=") {
		s.Message = strings.TrimSpace(fields[3] + " " + fields[4] + " " + r)
		return true
	}
	s.ProcID = dash(fields[3])
	s.MsgID = dash(fields[4])
	// Structured data: "-" or one or more [ ... ] blocks (values may contain escaped ']').
	r = strings.TrimLeft(r, " ")
	if strings.HasPrefix(r, "-") {
		r = strings.TrimPrefix(r, "-")
	} else if strings.HasPrefix(r, "[") {
		end := sdEnd(r)
		s.SD = r[:end]
		r = r[end:]
	}
	r = strings.TrimPrefix(r, " ")
	r = strings.TrimPrefix(r, "\ufeff")
	s.Message = r
	_ = now
	return true
}

// sdEnd finds the end of consecutive SD elements, honoring quotes and \] escapes.
func sdEnd(r string) int {
	inQuote, esc := false, false
	i := 0
	for i < len(r) {
		c := r[i]
		switch {
		case esc:
			esc = false
		case c == '\\':
			esc = true
		case c == '"':
			inQuote = !inQuote
		case c == ']' && !inQuote:
			if i+1 < len(r) && r[i+1] == '[' {
				i++
				continue
			}
			return i + 1
		}
		i++
	}
	return len(r)
}

func dash(s string) string {
	if s == "-" {
		return ""
	}
	return s
}

func cutToken(s string) (tok, rest string, ok bool) {
	s = strings.TrimLeft(s, " ")
	if s == "" {
		return "", "", false
	}
	i := strings.IndexByte(s, ' ')
	if i < 0 {
		return s, "", true
	}
	return s[:i], s[i+1:], true
}

func looksLikeTag(tok string) bool {
	if strings.HasSuffix(tok, ":") || strings.HasPrefix(tok, "%") || strings.Contains(tok, "=") || strings.Contains(tok, "[") {
		return true
	}
	// Palo Alto CSV body directly after the timestamp ("1,2024/01/01 ...")
	if strings.Count(tok, ",") > 0 {
		return true
	}
	return false
}

func stripCiscoSeq(s string) string {
	// "000123: " prefix
	i := 0
	for i < len(s) && s[i] >= '0' && s[i] <= '9' {
		i++
	}
	if i > 0 && i < len(s)-1 && s[i] == ':' && s[i+1] == ' ' {
		s = s[i+2:]
	}
	s = strings.TrimPrefix(s, "*")
	s = strings.TrimPrefix(s, ".")
	return s
}

// parse3164Time recognizes:
//
//	"Oct 11 22:14:15", "Oct  1 22:14:15", "Oct 11 22:14:15.123",
//	"Oct 11 2024 22:14:15" (Cisco ASA with year), "2024-10-11T22:14:15Z" (rsyslog),
//	"2024-10-11 22:14:15".
func parse3164Time(s string, now time.Time, loc *time.Location) (time.Time, int, bool) {
	if len(s) >= 15 {
		if m, ok := months[strings.ToLower(s[:3])]; ok && s[3] == ' ' {
			p := 4
			if s[p] == ' ' {
				p++
			}
			d, n := atoiPrefix(s[p:])
			if n == 0 || d < 1 || d > 31 {
				return time.Time{}, 0, false
			}
			p += n
			if p >= len(s) || s[p] != ' ' {
				return time.Time{}, 0, false
			}
			p++
			year := now.Year()
			hasYear := false
			if y, n := atoiPrefix(s[p:]); n == 4 && p+n < len(s) && s[p+n] == ' ' {
				year, hasYear = y, true
				p += n + 1
			}
			hh, mm, ss, ns, n, ok := parseClock(s[p:])
			if !ok {
				return time.Time{}, 0, false
			}
			p += n
			t := time.Date(year, m, d, hh, mm, ss, ns, loc)
			// RFC3164 has no year: if the result is far in the future it's from last year.
			if !hasYear && t.Sub(now) > 48*time.Hour {
				t = t.AddDate(-1, 0, 0)
			}
			return t, p, true
		}
	}
	if len(s) >= 19 && s[4] == '-' && s[7] == '-' && (s[10] == 'T' || s[10] == ' ') {
		end := strings.IndexByte(s[11:], ' ')
		var tsStr string
		if end < 0 {
			tsStr = s
		} else {
			tsStr = s[:11+end]
		}
		tsStr = strings.TrimSuffix(tsStr, ":")
		for _, layout := range []string{time.RFC3339Nano, "2006-01-02T15:04:05", "2006-01-02 15:04:05", "2006-01-02T15:04:05.999999999"} {
			if t, err := time.ParseInLocation(layout, tsStr, loc); err == nil {
				n := len(tsStr)
				if n < len(s) && s[n] == ':' {
					n++
				}
				return t, n, true
			}
		}
		// "2024-10-11 22:14:15 host ..." (space separated date and time)
		if s[10] == ' ' {
			if t, err := time.ParseInLocation("2006-01-02 15:04:05", s[:19], loc); err == nil {
				return t, 19, true
			}
		}
	}
	return time.Time{}, 0, false
}

func parseClock(s string) (hh, mm, ss, ns, n int, ok bool) {
	if len(s) < 8 || s[2] != ':' || s[5] != ':' {
		return
	}
	var err error
	if hh, err = strconv.Atoi(s[0:2]); err != nil {
		return
	}
	if mm, err = strconv.Atoi(s[3:5]); err != nil {
		return
	}
	if ss, err = strconv.Atoi(s[6:8]); err != nil {
		return
	}
	n = 8
	if n < len(s) && s[n] == '.' {
		j := n + 1
		for j < len(s) && s[j] >= '0' && s[j] <= '9' {
			j++
		}
		frac := s[n+1 : j]
		if len(frac) > 0 {
			for len(frac) < 9 {
				frac += "0"
			}
			ns, _ = strconv.Atoi(frac[:9])
		}
		n = j
	}
	if n < len(s) && s[n] == ':' { // Cisco "00:00:00.000:"
		n++
	}
	// Optional timezone abbreviation like " UTC" is left in the stream.
	return hh, mm, ss, ns, n, true
}

func atoiPrefix(s string) (int, int) {
	n := 0
	v := 0
	for n < len(s) && s[n] >= '0' && s[n] <= '9' && n < 9 {
		v = v*10 + int(s[n]-'0')
		n++
	}
	return v, n
}

// SyslogSeverityToLevel maps syslog severity (0 emerg .. 7 debug) to schema severity.
func SyslogSeverityToLevel(sev int) uint8 {
	switch {
	case sev <= 2:
		return 5
	case sev == 3:
		return 4
	case sev == 4:
		return 3
	case sev == 5:
		return 2
	default:
		return 1
	}
}
