// Package mailer sends Logged's email (user invitations, test messages)
// through SMTP or Microsoft Graph (an Exchange Online mailbox).
package mailer

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"mime/quotedprintable"
	"net"
	"net/http"
	"net/mail"
	"net/smtp"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// Config is the outbound mail setup (Settings → Email, or LOGGED_SMTP_* env).
// Secrets are held encrypted by the caller; Password/ClientSecret here are plain.
type Config struct {
	Provider string `json:"provider"` // smtp, graph ("" = not configured)
	From     string `json:"from"`
	FromName string `json:"from_name,omitempty"`

	// SMTP
	Host     string `json:"host,omitempty"`
	Port     int    `json:"port,omitempty"`
	Security string `json:"security,omitempty"` // starttls (default), tls, none
	Username string `json:"username,omitempty"`
	Password string `json:"-"`

	// Microsoft Graph: an app registration with the Mail.Send application
	// permission sends as the From mailbox.
	TenantID     string `json:"tenant_id,omitempty"`
	ClientID     string `json:"client_id,omitempty"`
	ClientSecret string `json:"-"`

	// overridable in tests
	LoginURL string `json:"-"`
	GraphURL string `json:"-"`
}

// Message is one email.
type Message struct {
	To      []string
	Subject string
	Text    string
	HTML    string
}

// Validate checks the configuration without contacting anything.
func (c Config) Validate() error {
	if _, err := mail.ParseAddress(c.From); err != nil {
		return errors.New("from must be an email address")
	}
	switch c.Provider {
	case "smtp":
		if c.Host == "" || strings.ContainsAny(c.Host, " /\r\n") {
			return errors.New("SMTP host is required")
		}
		if c.Port < 1 || c.Port > 65535 {
			return errors.New("SMTP port must be 1-65535")
		}
		switch c.Security {
		case "", "starttls", "tls", "none":
		default:
			return errors.New("security must be starttls, tls or none")
		}
	case "graph":
		if c.TenantID == "" || c.ClientID == "" {
			return errors.New("directory (tenant) id and client id are required")
		}
	default:
		return errors.New("provider must be smtp or graph")
	}
	return nil
}

// Send delivers a message.
func Send(ctx context.Context, c Config, m Message) error {
	if err := c.Validate(); err != nil {
		return err
	}
	if len(m.To) == 0 || len(m.To) > 50 {
		return errors.New("1-50 recipients")
	}
	for _, to := range m.To {
		if _, err := mail.ParseAddress(to); err != nil || strings.ContainsAny(to, "\r\n") {
			return fmt.Errorf("invalid recipient %q", to)
		}
	}
	m.Subject = strings.NewReplacer("\r", " ", "\n", " ").Replace(m.Subject)
	if c.Provider == "graph" {
		return sendGraph(ctx, c, m)
	}
	return sendSMTP(ctx, c, m)
}

func (c Config) fromHeader() string {
	return (&mail.Address{Name: c.FromName, Address: c.From}).String()
}

// --- SMTP

func buildMIME(c Config, m Message) []byte {
	var b bytes.Buffer
	boundary := randHex(12)
	hdr := func(k, v string) { fmt.Fprintf(&b, "%s: %s\r\n", k, v) }
	hdr("From", c.fromHeader())
	hdr("To", strings.Join(m.To, ", "))
	hdr("Subject", mime.QEncoding.Encode("utf-8", m.Subject))
	hdr("Date", time.Now().Format(time.RFC1123Z))
	host := "logged.local"
	if i := strings.LastIndexByte(c.From, '@'); i > 0 {
		host = c.From[i+1:]
	}
	hdr("Message-ID", "<"+randHex(16)+"@"+host+">")
	hdr("MIME-Version", "1.0")
	hdr("Content-Type", `multipart/alternative; boundary="`+boundary+`"`)
	b.WriteString("\r\n")
	part := func(ctype, body string) {
		fmt.Fprintf(&b, "--%s\r\nContent-Type: %s; charset=utf-8\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n", boundary, ctype)
		w := quotedprintable.NewWriter(&b)
		_, _ = w.Write([]byte(body))
		_ = w.Close()
		b.WriteString("\r\n")
	}
	part("text/plain", m.Text)
	if m.HTML != "" {
		part("text/html", m.HTML)
	}
	fmt.Fprintf(&b, "--%s--\r\n", boundary)
	return b.Bytes()
}

func sendSMTP(ctx context.Context, c Config, m Message) error {
	addr := net.JoinHostPort(c.Host, strconv.Itoa(c.Port))
	d := net.Dialer{Timeout: 15 * time.Second}
	tcfg := &tls.Config{ServerName: c.Host, MinVersion: tls.VersionTLS12}
	var conn net.Conn
	var err error
	if c.Security == "tls" {
		conn, err = tls.DialWithDialer(&d, "tcp", addr, tcfg)
	} else {
		conn, err = d.DialContext(ctx, "tcp", addr)
	}
	if err != nil {
		return fmt.Errorf("connect %s: %w", addr, err)
	}
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	} else {
		_ = conn.SetDeadline(time.Now().Add(60 * time.Second))
	}
	cl, err := smtp.NewClient(conn, c.Host)
	if err != nil {
		conn.Close()
		return fmt.Errorf("smtp greeting: %w", err)
	}
	defer cl.Close()
	if c.Security == "" || c.Security == "starttls" {
		if ok, _ := cl.Extension("STARTTLS"); !ok {
			return errors.New("server does not offer STARTTLS; choose security tls or none")
		}
		if err := cl.StartTLS(tcfg); err != nil {
			return fmt.Errorf("starttls: %w", err)
		}
	}
	if c.Username != "" {
		if ok, _ := cl.Extension("AUTH"); !ok {
			return errors.New("server does not offer authentication")
		}
		// net/smtp refuses PLAIN over an unencrypted link except to localhost.
		if err := cl.Auth(smtp.PlainAuth("", c.Username, c.Password, c.Host)); err != nil {
			return fmt.Errorf("authentication failed: %w", err)
		}
	}
	if err := cl.Mail(c.From); err != nil {
		return fmt.Errorf("MAIL FROM rejected: %w", err)
	}
	for _, to := range m.To {
		if err := cl.Rcpt(to); err != nil {
			return fmt.Errorf("recipient %s rejected: %w", to, err)
		}
	}
	w, err := cl.Data()
	if err != nil {
		return err
	}
	if _, err := w.Write(buildMIME(c, m)); err != nil {
		return err
	}
	if err := w.Close(); err != nil {
		return fmt.Errorf("message rejected: %w", err)
	}
	return cl.Quit()
}

// --- Microsoft Graph

func sendGraph(ctx context.Context, c Config, m Message) error {
	login := strings.TrimRight(firstNonEmpty(c.LoginURL, "https://login.microsoftonline.com"), "/")
	graph := strings.TrimRight(firstNonEmpty(c.GraphURL, "https://graph.microsoft.com"), "/")
	hc := &http.Client{Timeout: 20 * time.Second}
	form := url.Values{"grant_type": {"client_credentials"}, "client_id": {c.ClientID}, "client_secret": {c.ClientSecret},
		"scope": {"https://graph.microsoft.com/.default"}}
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, login+"/"+url.PathEscape(c.TenantID)+"/oauth2/v2.0/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := hc.Do(req)
	if err != nil {
		return fmt.Errorf("token: %w", err)
	}
	var tok struct {
		AccessToken string `json:"access_token"`
		Error       string `json:"error_description"`
	}
	_ = json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&tok)
	resp.Body.Close()
	if resp.StatusCode != 200 || tok.AccessToken == "" {
		return fmt.Errorf("token request failed (HTTP %d): %s", resp.StatusCode, firstLine(tok.Error))
	}
	var to []map[string]any
	for _, a := range m.To {
		to = append(to, map[string]any{"emailAddress": map[string]string{"address": a}})
	}
	body := map[string]any{"message": map[string]any{"subject": m.Subject, "toRecipients": to,
		"body": map[string]string{"contentType": map[bool]string{true: "HTML", false: "Text"}[m.HTML != ""], "content": firstNonEmpty(m.HTML, m.Text)}},
		"saveToSentItems": false}
	bb, _ := json.Marshal(body)
	req, _ = http.NewRequestWithContext(ctx, http.MethodPost, graph+"/v1.0/users/"+url.PathEscape(c.From)+"/sendMail", bytes.NewReader(bb))
	req.Header.Set("Authorization", "Bearer "+tok.AccessToken)
	req.Header.Set("Content-Type", "application/json")
	resp, err = hc.Do(req)
	if err != nil {
		return fmt.Errorf("sendMail: %w", err)
	}
	msg, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	resp.Body.Close()
	if resp.StatusCode != 202 {
		hint := ""
		if resp.StatusCode == 403 {
			hint = " (grant the app the Mail.Send application permission, and limit it to this mailbox with an application access policy)"
		}
		return fmt.Errorf("sendMail failed (HTTP %d)%s: %s", resp.StatusCode, hint, firstLine(string(msg)))
	}
	return nil
}

func randHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func firstNonEmpty(v ...string) string {
	for _, s := range v {
		if s != "" {
			return s
		}
	}
	return ""
}

func firstLine(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.IndexAny(s, "\r\n"); i >= 0 {
		s = s[:i]
	}
	if len(s) > 300 {
		s = s[:300]
	}
	return s
}
