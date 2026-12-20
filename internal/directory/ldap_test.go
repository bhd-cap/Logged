package directory

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/go-ldap/ldap/v3"
)

func TestValidateAndBindNames(t *testing.T) {
	good := Config{URLs: []string{"ldaps://dc01.corp.example.com"}, BaseDN: "DC=corp,DC=example,DC=com"}
	if err := good.Validate(); err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]Config{
		"plain ldap":      {URLs: []string{"ldap://dc01"}, BaseDN: "DC=x"},
		"no urls":         {BaseDN: "DC=x"},
		"no base":         {URLs: []string{"ldaps://dc01"}},
		"netbios missing": {URLs: []string{"ldaps://dc01"}, BaseDN: "DC=x", BindAs: "netbios"},
		"bad template":    {URLs: []string{"ldaps://dc01"}, BaseDN: "DC=x", BindAs: "dn", DNTemplate: "uid=x"},
		"bad CA":          {URLs: []string{"ldaps://dc01"}, BaseDN: "DC=x", CACert: "nope"},
	} {
		if c.Validate() == nil {
			t.Errorf("%s accepted", name)
		}
	}
	if (Config{URLs: []string{"ldap://dc01"}, BaseDN: "DC=x", StartTLS: true}).Validate() != nil {
		t.Error("StartTLS refused")
	}
	if n := (Config{}).bindName("jdoe@corp.example.com"); n != "jdoe@corp.example.com" {
		t.Errorf("upn: %s", n)
	}
	if n := (Config{BindAs: "netbios", NetBIOS: "CORP"}).bindName("jdoe@corp.example.com"); n != `CORP\jdoe` {
		t.Errorf("netbios: %s", n)
	}
	if n := (Config{BindAs: "dn", DNTemplate: "uid={user},ou=people,dc=example,dc=org"}).bindName("j,doe@x"); n != `uid=j\,doe,ou=people,dc=example,dc=org` {
		t.Errorf("dn escaping: %s", n)
	}
	if cnOf("CN=Domain Admins,CN=Users,DC=corp,DC=example,DC=com") != "Domain Admins" {
		t.Error("cnOf")
	}
}

func TestADBindErrors(t *testing.T) {
	for data, code := range map[string]string{"52e": "invalid", "775": "locked", "533": "disabled", "532": "password_expired", "773": "must_change"} {
		err := ldap.NewError(ldap.LDAPResultInvalidCredentials, errors.New("80090308: LdapErr: DSID-0C09041C, comment: AcceptSecurityContext error, data "+data+", v4563"))
		if got := bindError(err); got.Code != code {
			t.Errorf("%s: %s", data, got.Code)
		}
	}
	if got := bindError(errors.New("connection reset")); got.Code != "unavailable" {
		t.Errorf("network: %s", got.Code)
	}
	// empty passwords never reach the directory (unauthenticated binds succeed)
	_, err := Authenticate(context.Background(), Config{URLs: []string{"ldaps://192.0.2.1"}, BaseDN: "DC=x"}, "jdoe@x", "")
	var ae *AuthError
	if !errors.As(err, &ae) || ae.Code != "invalid" {
		t.Fatalf("empty password: %v", err)
	}
}

// LOGGED_TEST_LDAP=ldaps://ldap.example.org:50636 LOGGED_TEST_LDAP_CA=/path/ca.crt runs
// against an OpenLDAP server seeded with uid=jdoe (Correct-Horse-9) in cn=Logged-Admins.
func TestLiveLDAP(t *testing.T) {
	u := os.Getenv("LOGGED_TEST_LDAP")
	if u == "" {
		t.Skip("set LOGGED_TEST_LDAP to run against a directory")
	}
	ca, _ := os.ReadFile(os.Getenv("LOGGED_TEST_LDAP_CA"))
	c := Config{URLs: []string{"ldaps://127.0.0.1:1", u}, BaseDN: "dc=example,dc=org", BindAs: "dn", DNTemplate: "uid={user},ou=people,dc=example,dc=org", CACert: string(ca)}
	ctx := context.Background()
	usr, err := Authenticate(ctx, c, "jdoe@example.org", "Correct-Horse-9")
	if err != nil {
		t.Fatal(err)
	}
	if usr.SAM != "jdoe" || usr.Mail != "jdoe@example.org" || usr.DisplayName != "Jane Doe" || len(usr.Groups) < 1 || usr.Groups[0] != "Logged-Admins" {
		t.Fatalf("user: %+v", usr)
	}
	var ae *AuthError
	if _, err := Authenticate(ctx, c, "jdoe@example.org", "wrong"); !errors.As(err, &ae) || ae.Code != "invalid" {
		t.Fatalf("wrong password: %v", err)
	}
	// StartTLS on the plain port works; without the CA the certificate is refused
	st := c
	st.URLs, st.StartTLS = []string{strings.Replace(strings.Replace(u, "ldaps://", "ldap://", 1), ":50636", ":50389", 1)}, true
	if _, err := Authenticate(ctx, st, "jdoe@example.org", "Correct-Horse-9"); err != nil {
		t.Fatalf("starttls: %v", err)
	}
	noCA := c
	noCA.CACert = ""
	if _, err := Authenticate(ctx, noCA, "jdoe@example.org", "Correct-Horse-9"); !errors.As(err, &ae) || ae.Code != "unavailable" {
		t.Fatalf("untrusted certificate accepted: %v", err)
	}
	// directory sync with a service account
	res, err := Sync(ctx, SyncJob{Connection: "c1", Config: c, BindDN: "cn=admin,dc=example,dc=org", Password: os.Getenv("LOGGED_TEST_LDAP_ADMIN_PW")})
	if err != nil {
		t.Fatal(err)
	}
	if res.Domain != "example.org" || len(res.Accounts) != 1 || res.Accounts[0].SAM != "jdoe" || !res.Accounts[0].Enabled ||
		len(res.Accounts[0].Privileged) != 1 || res.Accounts[0].Privileged[0] != "Domain Admins" {
		t.Fatalf("sync: %+v", res)
	}
	if _, err := Sync(ctx, SyncJob{Config: c, BindDN: "cn=admin,dc=example,dc=org", Password: "wrong"}); err == nil {
		t.Fatal("sync with a wrong service password")
	}
}

func TestADTimes(t *testing.T) {
	if got := fileTime("133500000000000000"); got.Year() != 2024 {
		t.Errorf("filetime: %v", got)
	}
	if !fileTime("0").IsZero() || !fileTime("9223372036854775807").IsZero() {
		t.Error("never")
	}
	if got := generalizedTime("20240115093000.0Z"); got.Month() != 1 || got.Hour() != 9 {
		t.Errorf("generalized: %v", got)
	}
	if DomainOf("DC=corp,DC=example,DC=com") != "corp.example.com" || DomainOf("OU=x,DC=a,DC=b") != "a.b" {
		t.Error("DomainOf")
	}
}
