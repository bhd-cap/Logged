package mailer

import (
	"bufio"
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

// fakeSMTP speaks just enough SMTP for net/smtp (no TLS, AUTH PLAIN).
func fakeSMTP(t *testing.T) (port int, got func() (string, []string, string)) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	var mu sync.Mutex
	var from, auth string
	var rcpts []string
	var data strings.Builder
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		r := bufio.NewReader(c)
		w := func(s string) { c.Write([]byte(s + "\r\n")) }
		w("220 fake ESMTP")
		for {
			line, err := r.ReadString('\n')
			if err != nil {
				return
			}
			cmd := strings.TrimSpace(line)
			mu.Lock()
			switch {
			case strings.HasPrefix(cmd, "EHLO"):
				w("250-fake\r\n250 AUTH PLAIN")
			case strings.HasPrefix(cmd, "AUTH PLAIN"):
				auth = cmd
				w("235 ok")
			case strings.HasPrefix(cmd, "MAIL FROM:"):
				from = cmd
				w("250 ok")
			case strings.HasPrefix(cmd, "RCPT TO:"):
				rcpts = append(rcpts, cmd)
				w("250 ok")
			case cmd == "DATA":
				w("354 go")
				for {
					l, _ := r.ReadString('\n')
					if strings.TrimSpace(l) == "." {
						break
					}
					data.WriteString(l)
				}
				w("250 queued")
			case cmd == "QUIT":
				w("221 bye")
				mu.Unlock()
				return
			default:
				w("250 ok")
			}
			mu.Unlock()
		}
	}()
	_ = auth
	return ln.Addr().(*net.TCPAddr).Port, func() (string, []string, string) {
		mu.Lock()
		defer mu.Unlock()
		return from, rcpts, data.String()
	}
}

func TestSMTP(t *testing.T) {
	port, got := fakeSMTP(t)
	c := Config{Provider: "smtp", From: "soc@blackhawk.example", FromName: "BlackHawk SOC", Host: "127.0.0.1", Port: port, Security: "none",
		Username: "relay", Password: "secret"}
	err := Send(context.Background(), c, Message{To: []string{"new.user@client.example"}, Subject: "You're invited\r\nBcc: evil@x",
		Text: "Accept: https://logged.example/accept", HTML: "<p>Accept</p>"})
	if err != nil {
		t.Fatal(err)
	}
	from, rcpts, data := got()
	if !strings.Contains(from, "soc@blackhawk.example") || len(rcpts) != 1 || !strings.Contains(rcpts[0], "new.user@client.example") {
		t.Fatalf("envelope: %q %v", from, rcpts)
	}
	if strings.Contains(data, "\r\nBcc:") || !strings.Contains(data, "multipart/alternative") || !strings.Contains(data, "Accept: https://logged.example/accept") {
		t.Fatalf("message:\n%s", data)
	}
}

func TestValidation(t *testing.T) {
	bad := []Config{
		{Provider: "smtp", From: "not-an-address", Host: "h", Port: 25},
		{Provider: "smtp", From: "a@b.c", Port: 25},
		{Provider: "smtp", From: "a@b.c", Host: "h", Port: 0},
		{Provider: "graph", From: "a@b.c"},
		{Provider: "pigeon", From: "a@b.c"},
	}
	for i, c := range bad {
		if c.Validate() == nil {
			t.Errorf("bad[%d] accepted", i)
		}
	}
	if err := Send(context.Background(), Config{Provider: "smtp", From: "a@b.c", Host: "127.0.0.1", Port: 1}, Message{To: []string{"x\r\nBcc: y@z"}}); err == nil {
		t.Fatal("header injection in recipient accepted")
	}
}

func TestGraph(t *testing.T) {
	var sent map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/oauth2/v2.0/token"):
			r.ParseForm()
			if r.Form.Get("client_secret") != "s3cret" {
				w.WriteHeader(401)
				w.Write([]byte(`{"error_description":"AADSTS7000215: Invalid client secret"}`))
				return
			}
			w.Write([]byte(`{"access_token":"tok"}`))
		case r.URL.Path == "/v1.0/users/soc@blackhawk.example/sendMail":
			if r.Header.Get("Authorization") != "Bearer tok" {
				w.WriteHeader(401)
				return
			}
			json.NewDecoder(r.Body).Decode(&sent)
			w.WriteHeader(202)
		default:
			w.WriteHeader(404)
		}
	}))
	defer srv.Close()
	c := Config{Provider: "graph", From: "soc@blackhawk.example", TenantID: "tid", ClientID: "cid", ClientSecret: "s3cret", LoginURL: srv.URL, GraphURL: srv.URL}
	if err := Send(context.Background(), c, Message{To: []string{"a@client.example"}, Subject: "Hi", Text: "t", HTML: "<b>h</b>"}); err != nil {
		t.Fatal(err)
	}
	msg := sent["message"].(map[string]any)
	if msg["subject"] != "Hi" || msg["body"].(map[string]any)["contentType"] != "HTML" {
		t.Fatalf("sent: %v", sent)
	}
	c.ClientSecret = "wrong"
	if err := Send(context.Background(), c, Message{To: []string{"a@client.example"}, Subject: "Hi", Text: "t"}); err == nil || !strings.Contains(err.Error(), "Invalid client secret") {
		t.Fatalf("bad secret: %v", err)
	}
}
