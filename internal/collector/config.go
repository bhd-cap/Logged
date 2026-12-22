// Package collector is the on-site forwarder: it receives syslog, NetFlow/IPFIX,
// HTTP pushes and tailed files, buffers to disk when the cloud is unreachable,
// and ships gzip batches to the Logged cloud.
package collector

import (
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/bhd-cap/logged/internal/scanner"
	"gopkg.in/yaml.v3"
)

// Config is the collector configuration file.
type Config struct {
	Cloud   CloudConfig   `yaml:"cloud"`
	Spool   SpoolConfig   `yaml:"spool"`
	Health  HealthConfig  `yaml:"health"`
	Inputs  []InputConfig `yaml:"inputs"`
	Sources []SourceHint  `yaml:"sources"`
	Filters []FilterRule  `yaml:"filters"`
	// Scanner is used until the cloud sends central scan settings.
	Scanner *scanner.Settings `yaml:"scanner"`
}

// CloudConfig points at the Logged cloud.
type CloudConfig struct {
	URL                string `yaml:"url"`
	Token              string `yaml:"token"`
	CAFile             string `yaml:"ca_file"`
	InsecureSkipVerify bool   `yaml:"insecure_skip_verify"`
	BatchSize          int    `yaml:"batch_size"`
	FlushInterval      string `yaml:"flush_interval"`
	Proxy              string `yaml:"proxy"`
	// Headers are added to every request to the cloud, and only to it: for
	// example the CF-Access-Client-Id and CF-Access-Client-Secret of a
	// Cloudflare Access service token. Values may use ${ENV_VARS}.
	Headers map[string]string `yaml:"headers"`
}

// SpoolConfig is the disk buffer.
type SpoolConfig struct {
	Dir      string `yaml:"dir"`
	MaxBytes string `yaml:"max_bytes"` // e.g. 10GB
}

// HealthConfig exposes /healthz, /status and /metrics (Zabbix HTTP agent friendly).
type HealthConfig struct {
	Listen string `yaml:"listen"`
}

// InputConfig defines one listener or file tail.
type InputConfig struct {
	Name       string            `yaml:"name"`
	Type       string            `yaml:"type"`     // syslog, netflow, http, file
	Protocol   string            `yaml:"protocol"` // syslog: udp, tcp, tls
	Listen     string            `yaml:"listen"`
	CertFile   string            `yaml:"cert_file"`
	KeyFile    string            `yaml:"key_file"`
	Path       string            `yaml:"path"`   // file: glob
	Format     string            `yaml:"format"` // file/http: "" (text) or json
	SourceType string            `yaml:"source_type"`
	Token      string            `yaml:"token"` // http: optional bearer token for local senders
	Fields     map[string]string `yaml:"fields"`
	Tags       []string          `yaml:"tags"`
	MaxMsg     int               `yaml:"max_message_bytes"`
	FromStart  bool              `yaml:"from_start"` // file: read existing content on first sight
}

// SourceHint applies a parser hint and fields to senders matching an IP/CIDR.
type SourceHint struct {
	Match      string            `yaml:"match"`
	SourceType string            `yaml:"source_type"`
	Fields     map[string]string `yaml:"fields"`
	Tags       []string          `yaml:"tags"`
	net        *net.IPNet
	ip         net.IP
}

// FilterRule drops matching messages locally (cost control for chatty sources).
type FilterRule struct {
	DropRegex  string `yaml:"drop_regex"`
	SourceType string `yaml:"source_type"`
	re         *regexp.Regexp
}

// LoadConfig reads YAML (path may be empty) and applies env overrides.
func LoadConfig(path string) (*Config, error) {
	cfg := &Config{}
	if path != "" {
		b, err := os.ReadFile(path)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
		if err == nil {
			if err := yaml.Unmarshal([]byte(os.ExpandEnv(string(b))), cfg); err != nil {
				return nil, fmt.Errorf("config: %w", err)
			}
		}
	}
	if v := os.Getenv("LOGGED_URL"); v != "" {
		cfg.Cloud.URL = v
	}
	if v := os.Getenv("LOGGED_TOKEN"); v != "" {
		cfg.Cloud.Token = v
	}
	if v := os.Getenv("LOGGED_SPOOL_DIR"); v != "" {
		cfg.Spool.Dir = v
	}
	if v := os.Getenv("LOGGED_HEALTH_LISTEN"); v != "" {
		cfg.Health.Listen = v
	}
	// a Cloudflare Access service token, for Docker setups configured by environment
	for env, h := range map[string]string{"LOGGED_CF_ACCESS_CLIENT_ID": "CF-Access-Client-Id", "LOGGED_CF_ACCESS_CLIENT_SECRET": "CF-Access-Client-Secret"} {
		if v := os.Getenv(env); v != "" {
			if cfg.Cloud.Headers == nil {
				cfg.Cloud.Headers = map[string]string{}
			}
			cfg.Cloud.Headers[h] = v
		}
	}
	if os.Getenv("LOGGED_INSECURE_SKIP_VERIFY") == "true" {
		cfg.Cloud.InsecureSkipVerify = true
	}
	cfg.defaults()
	return cfg, cfg.Validate()
}

func (c *Config) defaults() {
	if c.Cloud.BatchSize <= 0 {
		c.Cloud.BatchSize = 2000
	}
	if c.Cloud.FlushInterval == "" {
		c.Cloud.FlushInterval = "2s"
	}
	if c.Spool.Dir == "" {
		c.Spool.Dir = "/var/lib/logged"
	}
	if c.Spool.MaxBytes == "" {
		c.Spool.MaxBytes = "10GB"
	}
	if c.Health.Listen == "" {
		c.Health.Listen = "0.0.0.0:9601"
	}
	if len(c.Inputs) == 0 && os.Getenv("LOGGED_NO_DEFAULT_INPUTS") == "" {
		c.Inputs = DefaultInputs()
	}
}

// DefaultInputs listens on standard ports when no inputs are configured.
func DefaultInputs() []InputConfig {
	return []InputConfig{
		{Name: "syslog-udp", Type: "syslog", Protocol: "udp", Listen: "0.0.0.0:514"},
		{Name: "syslog-tcp", Type: "syslog", Protocol: "tcp", Listen: "0.0.0.0:514"},
		{Name: "netflow", Type: "netflow", Listen: "0.0.0.0:2055"},
		{Name: "http", Type: "http", Listen: "0.0.0.0:8088"},
	}
}

// Validate checks the configuration.
func (c *Config) Validate() error {
	if c.Cloud.URL == "" || c.Cloud.Token == "" {
		return errors.New("cloud.url and cloud.token (or LOGGED_URL / LOGGED_TOKEN) are required")
	}
	if !strings.HasPrefix(c.Cloud.Token, "lgc_") {
		return errors.New("cloud.token must be a collector token (lgc_…)")
	}
	if c.Scanner != nil {
		if err := c.Scanner.Validate(); err != nil {
			return fmt.Errorf("scanner: %w", err)
		}
	}
	if err := validateHeaders(c.Cloud.Headers); err != nil {
		return fmt.Errorf("cloud.headers: %w", err)
	}
	if _, err := time.ParseDuration(c.Cloud.FlushInterval); err != nil {
		return fmt.Errorf("cloud.flush_interval: %w", err)
	}
	if _, err := ParseBytes(c.Spool.MaxBytes); err != nil {
		return fmt.Errorf("spool.max_bytes: %w", err)
	}
	if err := ValidateInputs(c.Inputs); err != nil {
		return err
	}
	for i := range c.Sources {
		s := &c.Sources[i]
		if strings.Contains(s.Match, "/") {
			_, n, err := net.ParseCIDR(s.Match)
			if err != nil {
				return fmt.Errorf("sources[%d].match: %w", i, err)
			}
			s.net = n
		} else if ip := net.ParseIP(s.Match); ip != nil {
			s.ip = ip
		} else {
			return fmt.Errorf("sources[%d].match must be an IP or CIDR", i)
		}
	}
	for i := range c.Filters {
		re, err := regexp.Compile(c.Filters[i].DropRegex)
		if err != nil {
			return fmt.Errorf("filters[%d]: %w", i, err)
		}
		c.Filters[i].re = re
	}
	return nil
}

// ValidateInputs checks input definitions (also used for centrally managed config).
func ValidateInputs(ins []InputConfig) error {
	seen := map[string]bool{}
	for i := range ins {
		in := &ins[i]
		if in.Name == "" {
			in.Name = fmt.Sprintf("%s-%d", in.Type, i+1)
		}
		switch in.Type {
		case "syslog":
			if in.Protocol == "" {
				in.Protocol = "udp"
			}
			if in.Protocol != "udp" && in.Protocol != "tcp" && in.Protocol != "tls" {
				return fmt.Errorf("input %s: protocol must be udp, tcp or tls", in.Name)
			}
			if in.Protocol == "tls" && (in.CertFile == "" || in.KeyFile == "") {
				return fmt.Errorf("input %s: tls needs cert_file and key_file", in.Name)
			}
		case "netflow", "http":
		case "file":
			if in.Path == "" {
				return fmt.Errorf("input %s: path is required", in.Name)
			}
		default:
			return fmt.Errorf("input %s: unknown type %q", in.Name, in.Type)
		}
		if in.Type != "file" {
			if _, _, err := net.SplitHostPort(in.Listen); err != nil {
				return fmt.Errorf("input %s: listen: %w", in.Name, err)
			}
			key := in.Protocol + "/" + in.Listen
			if in.Type == "netflow" || in.Protocol == "udp" {
				key = "udp/" + in.Listen
			} else {
				key = "tcp/" + in.Listen
			}
			if seen[key] {
				return fmt.Errorf("input %s: %s is already used by another input", in.Name, key)
			}
			seen[key] = true
		}
		if in.MaxMsg <= 0 {
			in.MaxMsg = 64 << 10
		}
	}
	return nil
}

// ParseBytes parses "10GB", "512MB", "1024".
func ParseBytes(s string) (int64, error) {
	s = strings.ToUpper(strings.TrimSpace(s))
	mult := int64(1)
	for _, u := range []struct {
		suf string
		m   int64
	}{{"TB", 1 << 40}, {"GB", 1 << 30}, {"MB", 1 << 20}, {"KB", 1 << 10}, {"B", 1}} {
		if strings.HasSuffix(s, u.suf) {
			mult = u.m
			s = strings.TrimSpace(strings.TrimSuffix(s, u.suf))
			break
		}
	}
	n, err := strconv.ParseFloat(s, 64)
	if err != nil || n < 0 {
		return 0, fmt.Errorf("bad size %q", s)
	}
	return int64(n * float64(mult)), nil
}

// headerToken is an HTTP header name (an RFC 9110 token).
var headerToken = regexp.MustCompile("^[!#$%&'*+.^_`|~0-9A-Za-z-]+$")

// reservedHeaders are set by the collector itself.
var reservedHeaders = map[string]bool{"Authorization": true, "Host": true, "Content-Type": true, "Content-Length": true,
	"Content-Encoding": true, "Transfer-Encoding": true, "Connection": true, "User-Agent": true}

func validateHeaders(h map[string]string) error {
	for k, v := range h {
		ck := http.CanonicalHeaderKey(k)
		if !headerToken.MatchString(k) {
			return fmt.Errorf("%q is not a header name", k)
		}
		if reservedHeaders[ck] {
			return fmt.Errorf("%s is set by the collector and can't be overridden", ck)
		}
		if v == "" || strings.ContainsAny(v, "\r\n\x00") {
			return fmt.Errorf("%s: empty or invalid value", ck)
		}
	}
	return nil
}
