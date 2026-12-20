// Package directory talks to on-premises Active Directory (or any LDAP
// directory) from the collector: it checks a user's password with an LDAP
// bind for sign-in, and reads users and privileged groups for directory sync.
// The cloud server never connects to a client's domain controllers itself.
package directory

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strings"
	"time"

	"github.com/go-ldap/ldap/v3"
)

// Config locates a directory and says how to bind.
type Config struct {
	URLs   []string `json:"urls"`    // ldaps://dc01.corp.example.com:636 or ldap://… with StartTLS
	BaseDN string   `json:"base_dn"` // DC=corp,DC=example,DC=com
	// BindAs: upn (AD: user@domain, the default), netbios (AD: DOMAIN\user)
	// or dn (any LDAP: DNTemplate with {user} for the part before @).
	BindAs     string `json:"bind_as,omitempty"`
	NetBIOS    string `json:"netbios,omitempty"`
	DNTemplate string `json:"dn_template,omitempty"`
	StartTLS   bool   `json:"start_tls,omitempty"`
	CACert     string `json:"ca_cert,omitempty"`     // PEM of an internal CA
	SkipVerify bool   `json:"skip_verify,omitempty"` // only for testing; logged as a warning
	Timeout    int    `json:"timeout_sec,omitempty"`
}

// User is what a successful sign-in returns.
type User struct {
	DN          string   `json:"dn"`
	GUID        string   `json:"guid,omitempty"`
	UPN         string   `json:"upn,omitempty"`
	SAM         string   `json:"sam,omitempty"`
	Mail        string   `json:"mail,omitempty"`
	DisplayName string   `json:"display_name,omitempty"`
	Groups      []string `json:"groups,omitempty"` // CNs, nested membership included on AD
}

// AuthError explains a refused sign-in. Code is stable for the server.
type AuthError struct {
	Code    string // invalid, locked, disabled, expired, password_expired, must_change, not_allowed, unavailable, config
	Message string
}

func (e *AuthError) Error() string { return e.Message }

func (c Config) timeout() time.Duration {
	if c.Timeout > 0 && c.Timeout <= 60 {
		return time.Duration(c.Timeout) * time.Second
	}
	return 8 * time.Second
}

// Validate checks a configuration before it's saved.
func (c Config) Validate() error {
	if len(c.URLs) == 0 || len(c.URLs) > 10 {
		return errors.New("list one to ten domain controller URLs")
	}
	for _, raw := range c.URLs {
		u, err := url.Parse(raw)
		if err != nil || u.Host == "" {
			return fmt.Errorf("%q isn't an LDAP URL such as ldaps://dc01.corp.example.com", raw)
		}
		switch u.Scheme {
		case "ldaps":
		case "ldap":
			if !c.StartTLS {
				return fmt.Errorf("%s would send passwords unencrypted: use ldaps:// or turn on StartTLS", raw)
			}
		default:
			return fmt.Errorf("%q must start with ldaps:// or ldap://", raw)
		}
	}
	if strings.TrimSpace(c.BaseDN) == "" {
		return errors.New("the base DN is required, such as DC=corp,DC=example,DC=com")
	}
	switch c.BindAs {
	case "", "upn":
	case "netbios":
		if c.NetBIOS == "" {
			return errors.New("the NetBIOS domain name is required, such as CORP")
		}
	case "dn":
		if !strings.Contains(c.DNTemplate, "{user}") {
			return errors.New("the DN template needs {user}, such as uid={user},ou=people,dc=example,dc=com")
		}
	default:
		return fmt.Errorf("unknown bind style %q", c.BindAs)
	}
	if c.CACert != "" {
		if !x509.NewCertPool().AppendCertsFromPEM([]byte(c.CACert)) {
			return errors.New("the CA certificate isn't valid PEM")
		}
	}
	return nil
}

func (c Config) tlsConfig(host string) *tls.Config {
	tc := &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12, InsecureSkipVerify: c.SkipVerify} //nolint:gosec // opt-in, warned about in the UI
	if c.CACert != "" {
		pool, err := x509.SystemCertPool()
		if err != nil || pool == nil {
			pool = x509.NewCertPool()
		}
		pool.AppendCertsFromPEM([]byte(c.CACert))
		tc.RootCAs = pool
	}
	return tc
}

// connect dials the first reachable domain controller over TLS.
func (c Config) connect(ctx context.Context) (*ldap.Conn, error) {
	var last error
	for _, raw := range c.URLs {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		u, err := url.Parse(raw)
		if err != nil {
			last = err
			continue
		}
		d := &net.Dialer{Timeout: c.timeout()}
		var conn *ldap.Conn
		if u.Scheme == "ldaps" {
			conn, err = ldap.DialURL(raw, ldap.DialWithDialer(d), ldap.DialWithTLSConfig(c.tlsConfig(u.Hostname())))
		} else {
			conn, err = ldap.DialURL(raw, ldap.DialWithDialer(d))
			if err == nil {
				if err = conn.StartTLS(c.tlsConfig(u.Hostname())); err != nil {
					conn.Close()
					conn = nil
				}
			}
		}
		if err != nil {
			last = fmt.Errorf("%s: %w", u.Host, err)
			continue
		}
		conn.SetTimeout(c.timeout())
		return conn, nil
	}
	return nil, last
}

// bindName is what the user binds as, from what they typed (an email/UPN).
func (c Config) bindName(username string) string {
	local := username
	if i := strings.IndexByte(username, '@'); i > 0 {
		local = username[:i]
	}
	switch c.BindAs {
	case "netbios":
		return c.NetBIOS + `\` + local
	case "dn":
		return strings.ReplaceAll(c.DNTemplate, "{user}", ldap.EscapeDN(local))
	}
	return username
}

// adErrors maps Active Directory's "data NNN" sub-codes on a failed bind.
var adErrors = map[string]*AuthError{
	"525": {"invalid", "invalid email or password"},
	"52e": {"invalid", "invalid email or password"},
	"530": {"not_allowed", "your account isn't allowed to sign in at this time"},
	"531": {"not_allowed", "your account isn't allowed to sign in from here"},
	"532": {"password_expired", "your password has expired; change it on a domain computer, then sign in"},
	"533": {"disabled", "your account is disabled"},
	"701": {"expired", "your account has expired"},
	"773": {"must_change", "you must change your password before signing in; change it on a domain computer first"},
	"775": {"locked", "your account is locked out; wait or ask your IT team to unlock it"},
}

func bindError(err error) *AuthError {
	if ldap.IsErrorWithCode(err, ldap.LDAPResultInvalidCredentials) {
		msg := strings.ToLower(err.Error())
		for code, ae := range adErrors {
			if strings.Contains(msg, "data "+code) {
				return ae
			}
		}
		return &AuthError{"invalid", "invalid email or password"}
	}
	if ldap.IsErrorWithCode(err, ldap.LDAPResultUnwillingToPerform) || ldap.IsErrorWithCode(err, ldap.LDAPResultInappropriateAuthentication) {
		return &AuthError{"invalid", "invalid email or password"}
	}
	return &AuthError{"unavailable", "the directory couldn't be reached: " + err.Error()}
}

// Authenticate checks a password with an LDAP bind and returns the account.
func Authenticate(ctx context.Context, c Config, username, password string) (*User, error) {
	// An empty password is an "unauthenticated bind", which LDAP servers
	// accept as success: never let it through.
	if strings.TrimSpace(username) == "" || password == "" {
		return nil, &AuthError{"invalid", "invalid email or password"}
	}
	if err := c.Validate(); err != nil {
		return nil, &AuthError{"config", err.Error()}
	}
	ctx, cancel := context.WithTimeout(ctx, 2*c.timeout())
	defer cancel()
	conn, err := c.connect(ctx)
	if err != nil {
		return nil, &AuthError{"unavailable", "no domain controller answered: " + err.Error()}
	}
	defer conn.Close()
	if err := conn.Bind(c.bindName(username), password); err != nil {
		return nil, bindError(err)
	}
	u, err := c.lookup(conn, username)
	if err != nil {
		return nil, &AuthError{"unavailable", "signed in, but the account couldn't be read: " + err.Error()}
	}
	return u, nil
}

var userAttrs = []string{"distinguishedName", "objectGUID", "userPrincipalName", "sAMAccountName", "mail", "displayName", "cn", "memberOf", "uid"}

// lookup reads the signed-in user's own entry and groups.
func (c Config) lookup(conn *ldap.Conn, username string) (*User, error) {
	var req *ldap.SearchRequest
	if c.BindAs == "dn" {
		req = ldap.NewSearchRequest(c.bindName(username), ldap.ScopeBaseObject, ldap.NeverDerefAliases, 1, int(c.timeout().Seconds()), false,
			"(objectClass=*)", userAttrs, nil)
	} else {
		local := username
		if i := strings.IndexByte(username, '@'); i > 0 {
			local = username[:i]
		}
		filter := fmt.Sprintf("(&(objectCategory=person)(objectClass=user)(|(userPrincipalName=%s)(sAMAccountName=%s)))", ldap.EscapeFilter(username), ldap.EscapeFilter(local))
		req = ldap.NewSearchRequest(c.BaseDN, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 2, int(c.timeout().Seconds()), false, filter, userAttrs, nil)
	}
	res, err := conn.Search(req)
	if err != nil {
		return nil, err
	}
	if len(res.Entries) != 1 {
		return nil, fmt.Errorf("expected one entry for %s, found %d", username, len(res.Entries))
	}
	e := res.Entries[0]
	u := &User{DN: e.DN, UPN: e.GetAttributeValue("userPrincipalName"), SAM: firstNonEmpty(e.GetAttributeValue("sAMAccountName"), e.GetAttributeValue("uid")),
		Mail: e.GetAttributeValue("mail"), DisplayName: firstNonEmpty(e.GetAttributeValue("displayName"), e.GetAttributeValue("cn"))}
	if g := e.GetRawAttributeValue("objectGUID"); len(g) == 16 {
		u.GUID = hex.EncodeToString(g)
	}
	u.Groups = c.groups(conn, e)
	return u, nil
}

// groups returns group names, including nested membership on AD.
func (c Config) groups(conn *ldap.Conn, e *ldap.Entry) []string {
	seen := map[string]bool{}
	var out []string
	add := func(dn string) {
		cn := cnOf(dn)
		if cn != "" && !seen[strings.ToLower(cn)] && len(out) < 500 {
			seen[strings.ToLower(cn)] = true
			out = append(out, cn)
		}
	}
	// AD's "in chain" rule follows nested groups in one query
	req := ldap.NewSearchRequest(c.BaseDN, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 500, int(c.timeout().Seconds()), false,
		fmt.Sprintf("(&(objectClass=group)(member:1.2.840.113556.1.4.1941:=%s))", ldap.EscapeFilter(e.DN)), []string{"distinguishedName"}, nil)
	if res, err := conn.Search(req); err == nil {
		for _, g := range res.Entries {
			add(g.DN)
		}
	}
	for _, dn := range e.GetAttributeValues("memberOf") { // direct groups (any LDAP with memberOf)
		add(dn)
	}
	return out
}

// cnOf returns the first CN of a DN ("CN=Domain Admins,CN=Users,DC=…" -> "Domain Admins").
func cnOf(dn string) string {
	p, err := ldap.ParseDN(dn)
	if err != nil || len(p.RDNs) == 0 {
		return ""
	}
	for _, a := range p.RDNs[0].Attributes {
		if strings.EqualFold(a.Type, "cn") {
			return a.Value
		}
	}
	return ""
}

func firstNonEmpty(v ...string) string {
	for _, s := range v {
		if s != "" {
			return s
		}
	}
	return ""
}
