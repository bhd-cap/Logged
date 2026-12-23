package server

import (
	"net/http/httptest"
	"testing"
)

func TestClientIP(t *testing.T) {
	cases := []struct {
		name   string
		header string
		trust  bool
		set    map[string][]string
		want   string
	}{
		{"direct", "", false, map[string][]string{"X-Forwarded-For": {"198.51.100.7"}}, "10.0.0.2"},
		{"proxy, one hop", "", true, map[string][]string{"X-Forwarded-For": {"198.51.100.7"}}, "198.51.100.7"},
		// a proxy that appends: the client's own value comes first and is ignored
		{"spoofed first entry", "", true, map[string][]string{"X-Forwarded-For": {"1.2.3.4, 198.51.100.7"}}, "198.51.100.7"},
		{"several headers", "", true, map[string][]string{"X-Forwarded-For": {"1.2.3.4", "198.51.100.7"}}, "198.51.100.7"},
		{"x-real-ip", "", true, map[string][]string{"X-Real-Ip": {"198.51.100.8"}}, "198.51.100.8"},
		{"garbage falls back", "", true, map[string][]string{"X-Forwarded-For": {"not-an-ip"}}, "10.0.0.2"},
		{"cloudflare header wins", "CF-Connecting-IP", true, map[string][]string{"Cf-Connecting-Ip": {"2001:db8::1"}, "X-Forwarded-For": {"1.2.3.4"}}, "2001:db8::1"},
		{"cloudflare header missing", "CF-Connecting-IP", false, map[string][]string{"X-Forwarded-For": {"1.2.3.4"}}, "10.0.0.2"},
		{"mapped v4", "CF-Connecting-IP", false, map[string][]string{"Cf-Connecting-Ip": {"::ffff:198.51.100.9"}}, "198.51.100.9"},
	}
	for _, c := range cases {
		r := httptest.NewRequest("GET", "/", nil)
		r.RemoteAddr = "10.0.0.2:51234"
		for k, vs := range c.set {
			for _, v := range vs {
				r.Header.Add(k, v)
			}
		}
		if got := clientIP(r, c.header, c.trust); got != c.want {
			t.Errorf("%s: got %q, want %q", c.name, got, c.want)
		}
	}
}
