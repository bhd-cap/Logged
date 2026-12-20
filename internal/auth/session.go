package auth

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

// Cookie names.
const (
	SessionCookie = "logged_session"
	FlowCookie    = "logged_oidc"
)

// Sessions issues and verifies session tokens (HS256 JWTs in an HttpOnly cookie).
type Sessions struct {
	key    []byte
	TTL    time.Duration
	Secure bool // set the Secure cookie attribute (true behind HTTPS)
}

// NewSessions derives the signing key from the server secret.
func NewSessions(secret string, secure bool) *Sessions {
	k := sha256.Sum256([]byte("logged-session-v1:" + secret))
	return &Sessions{key: k[:], TTL: 12 * time.Hour, Secure: secure}
}

type sessionClaims struct {
	TV int `json:"tv"`
	jwt.RegisteredClaims
}

// Issue creates a token for a user.
func (s *Sessions) Issue(userID string, tokenVersion int) (string, time.Time, error) {
	exp := time.Now().Add(s.TTL)
	c := sessionClaims{TV: tokenVersion, RegisteredClaims: jwt.RegisteredClaims{
		Subject: userID, ExpiresAt: jwt.NewNumericDate(exp), IssuedAt: jwt.NewNumericDate(time.Now()), Issuer: "logged",
	}}
	tok, err := jwt.NewWithClaims(jwt.SigningMethodHS256, c).SignedString(s.key)
	return tok, exp, err
}

// Verify validates a token and returns the user id and token version.
func (s *Sessions) Verify(tok string) (string, int, error) {
	var c sessionClaims
	_, err := jwt.ParseWithClaims(tok, &c, func(t *jwt.Token) (any, error) {
		if t.Method != jwt.SigningMethodHS256 {
			return nil, errors.New("unexpected signing method")
		}
		return s.key, nil
	}, jwt.WithIssuer("logged"), jwt.WithExpirationRequired())
	if err != nil {
		return "", 0, err
	}
	return c.Subject, c.TV, nil
}

// SetCookie writes the session cookie.
func (s *Sessions) SetCookie(w http.ResponseWriter, tok string, exp time.Time) {
	http.SetCookie(w, &http.Cookie{Name: SessionCookie, Value: tok, Path: "/", Expires: exp, HttpOnly: true, Secure: s.Secure, SameSite: http.SameSiteLaxMode})
}

// ClearCookie removes the session cookie.
func (s *Sessions) ClearCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{Name: SessionCookie, Value: "", Path: "/", MaxAge: -1, HttpOnly: true, Secure: s.Secure, SameSite: http.SameSiteLaxMode})
}

// Sign/Unsign protect small JSON payloads (OIDC flow state) with HMAC.
func (s *Sessions) Sign(v any) (string, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return "", err
	}
	mac := hmac.New(sha256.New, s.key)
	mac.Write(b)
	return base64.RawURLEncoding.EncodeToString(b) + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil)), nil
}

// Unsign verifies and decodes a Sign()ed value.
func (s *Sessions) Unsign(tok string, v any) error {
	i := strings.LastIndexByte(tok, '.')
	if i < 0 {
		return errors.New("malformed")
	}
	b, err := base64.RawURLEncoding.DecodeString(tok[:i])
	if err != nil {
		return err
	}
	sig, err := base64.RawURLEncoding.DecodeString(tok[i+1:])
	if err != nil {
		return err
	}
	mac := hmac.New(sha256.New, s.key)
	mac.Write(b)
	if !hmac.Equal(sig, mac.Sum(nil)) {
		return errors.New("bad signature")
	}
	return json.Unmarshal(b, v)
}

// RandomString returns a URL-safe random token.
func RandomString(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

// ---------------------------------------------------------------------------
// Login rate limiting (per key, sliding minute)

// Limiter is a tiny in-memory rate limiter.
type Limiter struct {
	mu     sync.Mutex
	max    int
	window time.Duration
	hits   map[string][]time.Time
}

// NewLimiter allows max attempts per window per key.
func NewLimiter(max int, window time.Duration) *Limiter {
	return &Limiter{max: max, window: window, hits: map[string][]time.Time{}}
}

// Allow records an attempt and reports whether it is permitted.
func (l *Limiter) Allow(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	h := l.hits[key]
	i := 0
	for i < len(h) && now.Sub(h[i]) > l.window {
		i++
	}
	h = h[i:]
	if len(h) >= l.max {
		l.hits[key] = h
		return false
	}
	l.hits[key] = append(h, now)
	if len(l.hits) > 100_000 {
		l.hits = map[string][]time.Time{}
	}
	return true
}
