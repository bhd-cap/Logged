package collector

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/bhd-cap/logged/internal/netflow"
	"github.com/bhd-cap/logged/internal/schema"
)

// emitFunc receives raw events from inputs.
type emitFunc func(schema.RawEvent)

// input is a running listener.
type input struct {
	cfg    InputConfig
	events atomic.Uint64
	errors atomic.Uint64
}

func (in *input) base(src string) schema.RawEvent {
	return schema.RawEvent{ReceivedAt: time.Now().UTC(), SourceIP: src, Input: in.cfg.Name, SourceType: in.cfg.SourceType,
		Tags: in.cfg.Tags, Fields: in.cfg.Fields}
}

func (in *input) run(ctx context.Context, emit emitFunc, spoolDir string) error {
	switch in.cfg.Type {
	case "syslog":
		if in.cfg.Protocol == "udp" {
			return in.syslogUDP(ctx, emit)
		}
		return in.syslogStream(ctx, emit)
	case "netflow":
		return in.netflowUDP(ctx, emit)
	case "http":
		return in.httpPush(ctx, emit)
	case "file":
		return in.tail(ctx, emit, spoolDir)
	}
	return errors.New("unknown input type")
}

func hostOf(a net.Addr) string {
	switch v := a.(type) {
	case *net.UDPAddr:
		return v.IP.String()
	case *net.TCPAddr:
		return v.IP.String()
	}
	h, _, _ := net.SplitHostPort(a.String())
	return h
}

// --- syslog over UDP: one datagram may carry several newline-separated messages.
func (in *input) syslogUDP(ctx context.Context, emit emitFunc) error {
	pc, err := net.ListenPacket("udp", in.cfg.Listen)
	if err != nil {
		return err
	}
	if uc, ok := pc.(*net.UDPConn); ok {
		_ = uc.SetReadBuffer(8 << 20)
	}
	go func() { <-ctx.Done(); pc.Close() }()
	buf := make([]byte, 65536)
	for {
		n, addr, err := pc.ReadFrom(buf)
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			in.errors.Add(1)
			continue
		}
		src := hostOf(addr)
		for _, msg := range strings.Split(strings.TrimRight(string(buf[:n]), "\r\n\x00"), "\n") {
			if msg = strings.TrimRight(msg, "\r"); msg == "" {
				continue
			}
			re := in.base(src)
			re.Raw = msg
			emit(re)
			in.events.Add(1)
		}
	}
}

// --- syslog over TCP/TLS with RFC 6587 octet-counting or newline framing.
func (in *input) syslogStream(ctx context.Context, emit emitFunc) error {
	var ln net.Listener
	var err error
	if in.cfg.Protocol == "tls" {
		cert, cerr := tls.LoadX509KeyPair(in.cfg.CertFile, in.cfg.KeyFile)
		if cerr != nil {
			return cerr
		}
		ln, err = tls.Listen("tcp", in.cfg.Listen, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12})
	} else {
		ln, err = net.Listen("tcp", in.cfg.Listen)
	}
	if err != nil {
		return err
	}
	go func() { <-ctx.Done(); ln.Close() }()
	var wg sync.WaitGroup
	defer wg.Wait()
	sem := make(chan struct{}, 2000)
	for {
		c, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			in.errors.Add(1)
			time.Sleep(50 * time.Millisecond)
			continue
		}
		select {
		case sem <- struct{}{}:
		default:
			c.Close() // connection limit
			in.errors.Add(1)
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			defer c.Close()
			go func() { <-ctx.Done(); c.Close() }()
			src := hostOf(c.RemoteAddr())
			r := bufio.NewReaderSize(c, 128<<10)
			for {
				_ = c.SetReadDeadline(time.Now().Add(15 * time.Minute))
				msg, err := readFrame(r, in.cfg.MaxMsg)
				if msg != "" {
					re := in.base(src)
					re.Raw = msg
					emit(re)
					in.events.Add(1)
				}
				if err != nil {
					if !errors.Is(err, io.EOF) && ctx.Err() == nil {
						in.errors.Add(1)
					}
					return
				}
			}
		}()
	}
}

// readFrame reads one syslog message: "LEN SP MSG" (octet counting) or a line.
func readFrame(r *bufio.Reader, max int) (string, error) {
	b, err := r.Peek(1)
	if err != nil {
		return "", err
	}
	if b[0] >= '1' && b[0] <= '9' {
		// Octet counting: digits then a space.
		hdr, err := r.Peek(min(12, r.Buffered()+1))
		if err != nil && len(hdr) == 0 {
			return "", err
		}
		sp := -1
		for i, c := range hdr {
			if c == ' ' {
				sp = i
				break
			}
			if c < '0' || c > '9' {
				break
			}
		}
		if sp > 0 {
			n, _ := strconv.Atoi(string(hdr[:sp]))
			if n > 0 && n <= max {
				if _, err := r.Discard(sp + 1); err != nil {
					return "", err
				}
				buf := make([]byte, n)
				if _, err := io.ReadFull(r, buf); err != nil {
					return "", err
				}
				return strings.TrimRight(string(buf), "\r\n"), nil
			}
		}
	}
	// Newline framing with a size cap.
	var sb strings.Builder
	for {
		line, err := r.ReadSlice('\n')
		if sb.Len()+len(line) <= max {
			sb.Write(line)
		}
		if err == bufio.ErrBufferFull {
			continue
		}
		s := strings.TrimRight(sb.String(), "\r\n\x00")
		if err != nil {
			return s, err
		}
		if s == "" {
			continue
		}
		return s, nil
	}
}

// --- NetFlow v5/v9/IPFIX
func (in *input) netflowUDP(ctx context.Context, emit emitFunc) error {
	pc, err := net.ListenPacket("udp", in.cfg.Listen)
	if err != nil {
		return err
	}
	if uc, ok := pc.(*net.UDPConn); ok {
		_ = uc.SetReadBuffer(16 << 20)
	}
	go func() { <-ctx.Done(); pc.Close() }()
	dec := netflow.NewDecoder()
	buf := make([]byte, 65536)
	for {
		n, addr, err := pc.ReadFrom(buf)
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			in.errors.Add(1)
			continue
		}
		src := hostOf(addr)
		flows, err := dec.Decode(buf[:n], src, time.Now().UTC())
		if err != nil {
			in.errors.Add(1)
			continue
		}
		for i := range flows {
			b, _ := json.Marshal(&flows[i])
			re := in.base(src)
			re.Format, re.Raw = "flow", string(b)
			if re.SourceType == "" {
				re.SourceType = "netflow"
			}
			emit(re)
			in.events.Add(1)
		}
	}
}

// --- HTTP push (Winlogbeat/NXLog/Fluent Bit/scripts): JSON array, NDJSON or text lines.
func (in *input) httpPush(ctx context.Context, emit emitFunc) error {
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("ok")) })
	handler := func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "POST only", 405)
			return
		}
		if in.cfg.Token != "" && r.Header.Get("Authorization") != "Bearer "+in.cfg.Token {
			http.Error(w, "unauthorized", 401)
			return
		}
		body, err := io.ReadAll(io.LimitReader(r.Body, 32<<20))
		if err != nil {
			http.Error(w, "read error", 400)
			return
		}
		src := hostOf(addrFromRequest(r))
		format := firstNonEmpty(r.URL.Query().Get("format"), in.cfg.Format)
		st := firstNonEmpty(r.URL.Query().Get("source_type"), in.cfg.SourceType)
		n := 0
		for _, item := range splitBody(body) {
			re := in.base(src)
			re.Raw = string(item)
			if st != "" {
				re.SourceType = st
			}
			if format == "json" || (len(item) > 0 && item[0] == '{') {
				re.Format = "json"
			}
			emit(re)
			n++
		}
		in.events.Add(uint64(n))
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"accepted":` + strconv.Itoa(n) + `}`))
	}
	mux.HandleFunc("/", handler)
	srv := &http.Server{Addr: in.cfg.Listen, Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	go func() { <-ctx.Done(); srv.Close() }()
	if err := srv.ListenAndServe(); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

type remoteAddr string

func (a remoteAddr) Network() string { return "tcp" }
func (a remoteAddr) String() string  { return string(a) }

func addrFromRequest(r *http.Request) net.Addr { return remoteAddr(r.RemoteAddr) }

func splitBody(b []byte) [][]byte {
	t := strings.TrimSpace(string(b))
	if strings.HasPrefix(t, "[") {
		var arr []json.RawMessage
		if json.Unmarshal([]byte(t), &arr) == nil {
			out := make([][]byte, 0, len(arr))
			for _, a := range arr {
				var s string
				if json.Unmarshal(a, &s) == nil {
					out = append(out, []byte(s))
				} else {
					out = append(out, a)
				}
			}
			return out
		}
	}
	var out [][]byte
	for _, line := range strings.Split(t, "\n") {
		if line = strings.TrimSpace(line); line != "" {
			out = append(out, []byte(line))
		}
	}
	return out
}

func firstNonEmpty(v ...string) string {
	for _, s := range v {
		if s != "" {
			return s
		}
	}
	return ""
}

// --- file tail (Zeek/Suricata JSON logs, app logs). Polling keeps it dependency-free.
type filePos struct {
	Offset int64  `json:"offset"`
	Inode  uint64 `json:"inode"`
	Size   int64  `json:"size"`
}

func (in *input) tail(ctx context.Context, emit emitFunc, spoolDir string) error {
	posFile := filepath.Join(spoolDir, "positions-"+sanitize(in.cfg.Name)+".json")
	pos := map[string]filePos{}
	if b, err := os.ReadFile(posFile); err == nil {
		_ = json.Unmarshal(b, &pos)
	}
	save := func() {
		b, _ := json.Marshal(pos)
		tmp := posFile + ".tmp"
		if os.WriteFile(tmp, b, 0o600) == nil {
			_ = os.Rename(tmp, posFile)
		}
	}
	first := len(pos) == 0
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	lastSave := time.Now()
	for {
		matches, _ := filepath.Glob(in.cfg.Path)
		for _, path := range matches {
			fi, err := os.Stat(path)
			if err != nil || fi.IsDir() {
				continue
			}
			p, known := pos[path]
			ino := inode(fi)
			switch {
			case !known && first && !in.cfg.FromStart:
				p = filePos{Offset: fi.Size(), Inode: ino}
			case !known:
				p = filePos{Inode: ino}
			case p.Inode != ino || fi.Size() < p.Offset: // rotated or truncated
				p = filePos{Inode: ino}
			}
			if fi.Size() > p.Offset {
				p.Offset = in.readFrom(path, p.Offset, emit)
			}
			p.Size = fi.Size()
			pos[path] = p
		}
		first = false
		if time.Since(lastSave) > 5*time.Second {
			save()
			lastSave = time.Now()
		}
		select {
		case <-ctx.Done():
			save()
			return nil
		case <-tick.C:
		}
	}
}

func (in *input) readFrom(path string, off int64, emit emitFunc) int64 {
	f, err := os.Open(path)
	if err != nil {
		in.errors.Add(1)
		return off
	}
	defer f.Close()
	if _, err := f.Seek(off, io.SeekStart); err != nil {
		return off
	}
	r := bufio.NewReaderSize(f, 256<<10)
	host, _ := os.Hostname()
	for {
		line, err := r.ReadString('\n')
		if err != nil { // partial line: leave it for the next poll
			return off
		}
		off += int64(len(line))
		line = strings.TrimRight(line, "\r\n")
		if line == "" || strings.HasPrefix(line, "#") { // skip Zeek TSV headers
			continue
		}
		re := in.base(host)
		re.Raw = line
		if in.cfg.Format == "json" || line[0] == '{' {
			re.Format = "json"
		}
		emit(re)
		in.events.Add(1)
	}
}

func sanitize(s string) string {
	return strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_' {
			return r
		}
		return '_'
	}, s)
}

func logInputErr(name string, err error) {
	slog.Error("input stopped", "input", name, "err", err)
}
