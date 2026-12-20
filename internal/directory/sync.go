package directory

import (
	"context"
	"encoding/hex"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/go-ldap/ldap/v3"
)

// SyncJob is a directory sync the cloud asks a collector to run.
type SyncJob struct {
	Connection    string `json:"connection"`
	Config        Config `json:"config"`
	BindDN        string `json:"bind_dn"`
	Password      string `json:"password"`
	IntervalHours int    `json:"interval_hours,omitempty"`
}

// Account is one user from the directory.
type Account struct {
	GUID        string    `json:"guid"`
	DN          string    `json:"dn"`
	SAM         string    `json:"sam,omitempty"`
	UPN         string    `json:"upn,omitempty"`
	Mail        string    `json:"mail,omitempty"`
	DisplayName string    `json:"display_name,omitempty"`
	Enabled     bool      `json:"enabled"`
	Privileged  []string  `json:"privileged,omitempty"` // privileged groups, nested membership included
	Groups      []string  `json:"groups,omitempty"`     // direct groups (first 50)
	LastLogon   time.Time `json:"last_logon,omitzero"`
	PasswordSet time.Time `json:"password_set,omitzero"`
	Created     time.Time `json:"created,omitzero"`
}

// SyncResult is what a collector uploads.
type SyncResult struct {
	Connection string    `json:"connection"`
	Domain     string    `json:"domain"`
	Accounts   []Account `json:"accounts"`
	Error      string    `json:"error,omitempty"`
}

// PrivilegedGroups are Active Directory's built-in groups whose members can
// take over the domain (directly or in a few steps).
var PrivilegedGroups = []string{"Domain Admins", "Enterprise Admins", "Schema Admins", "Administrators", "Account Operators",
	"Backup Operators", "Server Operators", "Print Operators", "DnsAdmins", "Group Policy Creator Owners", "Key Admins", "Enterprise Key Admins"}

// DomainOf turns a base DN into a DNS domain (DC=corp,DC=example,DC=com -> corp.example.com).
func DomainOf(baseDN string) string {
	p, err := ldap.ParseDN(baseDN)
	if err != nil {
		return strings.ToLower(baseDN)
	}
	var parts []string
	for _, r := range p.RDNs {
		for _, a := range r.Attributes {
			if strings.EqualFold(a.Type, "dc") {
				parts = append(parts, strings.ToLower(a.Value))
			}
		}
	}
	if len(parts) == 0 {
		return strings.ToLower(baseDN)
	}
	return strings.Join(parts, ".")
}

// fileTime converts AD's 100-nanosecond intervals since 1601.
func fileTime(v string) time.Time {
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil || n <= 0 || n == 9223372036854775807 {
		return time.Time{}
	}
	return time.Unix((n-116444736000000000)/10000000, 0).UTC()
}

func generalizedTime(v string) time.Time {
	t, err := time.Parse("20060102150405.0Z0700", v)
	if err != nil {
		t, _ = time.Parse("20060102150405Z0700", v)
	}
	return t.UTC()
}

const maxAccounts = 200000

// Sync reads every user and their privileged-group membership.
func Sync(ctx context.Context, job SyncJob) (*SyncResult, error) {
	c := job.Config
	if err := c.Validate(); err != nil {
		return nil, err
	}
	if job.BindDN == "" || job.Password == "" {
		return nil, fmt.Errorf("the sync needs a service account and its password")
	}
	conn, err := c.connect(ctx)
	if err != nil {
		return nil, fmt.Errorf("no domain controller answered: %w", err)
	}
	defer conn.Close()
	if err := conn.Bind(job.BindDN, job.Password); err != nil {
		return nil, fmt.Errorf("the service account couldn't sign in: %s", bindError(err).Message)
	}
	attrs := []string{"objectGUID", "sAMAccountName", "userPrincipalName", "mail", "displayName", "cn", "userAccountControl",
		"lastLogonTimestamp", "pwdLastSet", "whenCreated", "memberOf", "uid"}
	req := ldap.NewSearchRequest(c.BaseDN, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 300, false,
		"(&(objectCategory=person)(objectClass=user))", attrs, nil)
	res, err := conn.SearchWithPaging(req, 1000)
	if err != nil || res == nil || len(res.Entries) == 0 {
		// not Active Directory (no objectCategory): fall back to inetOrgPerson
		req.Filter = "(objectClass=inetOrgPerson)"
		res, err = conn.SearchWithPaging(req, 1000)
	}
	if err != nil {
		return nil, fmt.Errorf("listing users: %w", err)
	}
	out := &SyncResult{Connection: job.Connection, Domain: DomainOf(c.BaseDN)}
	byDN := map[string]*Account{}
	for _, e := range res.Entries {
		if len(out.Accounts) >= maxAccounts {
			break
		}
		a := Account{DN: e.DN, SAM: firstNonEmpty(e.GetAttributeValue("sAMAccountName"), e.GetAttributeValue("uid")), UPN: e.GetAttributeValue("userPrincipalName"),
			Mail: e.GetAttributeValue("mail"), DisplayName: firstNonEmpty(e.GetAttributeValue("displayName"), e.GetAttributeValue("cn")),
			LastLogon: fileTime(e.GetAttributeValue("lastLogonTimestamp")), PasswordSet: fileTime(e.GetAttributeValue("pwdLastSet")),
			Created: generalizedTime(e.GetAttributeValue("whenCreated")), Enabled: true}
		if strings.HasSuffix(a.SAM, "$") {
			continue // computer and managed service accounts
		}
		if g := e.GetRawAttributeValue("objectGUID"); len(g) == 16 {
			a.GUID = hex.EncodeToString(g)
		} else {
			a.GUID = strings.ToLower(e.DN)
		}
		if uac, err := strconv.Atoi(e.GetAttributeValue("userAccountControl")); err == nil && uac&2 != 0 {
			a.Enabled = false
		}
		for _, dn := range e.GetAttributeValues("memberOf") {
			if cn := cnOf(dn); cn != "" && len(a.Groups) < 50 {
				a.Groups = append(a.Groups, cn)
			}
		}
		out.Accounts = append(out.Accounts, a)
		byDN[strings.ToLower(e.DN)] = &out.Accounts[len(out.Accounts)-1]
	}
	// privileged groups, following nested membership where AD supports it
	for _, name := range PrivilegedGroups {
		gres, err := conn.Search(ldap.NewSearchRequest(c.BaseDN, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 5, 60, false,
			fmt.Sprintf("(&(|(objectClass=group)(objectClass=groupOfNames)(objectClass=groupOfUniqueNames))(cn=%s))", ldap.EscapeFilter(name)), []string{"cn"}, nil))
		if err != nil || len(gres.Entries) == 0 {
			continue
		}
		for _, g := range gres.Entries {
			members, err := conn.SearchWithPaging(ldap.NewSearchRequest(c.BaseDN, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 120, false,
				fmt.Sprintf("(memberOf:1.2.840.113556.1.4.1941:=%s)", ldap.EscapeFilter(g.DN)), []string{"cn"}, nil), 1000)
			if err != nil || members == nil || len(members.Entries) == 0 { // no in-chain rule outside AD: direct members
				members, err = conn.SearchWithPaging(ldap.NewSearchRequest(c.BaseDN, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 120, false,
					fmt.Sprintf("(memberOf=%s)", ldap.EscapeFilter(g.DN)), []string{"cn"}, nil), 1000)
			}
			if err != nil || members == nil {
				continue
			}
			for _, m := range members.Entries {
				if a := byDN[strings.ToLower(m.DN)]; a != nil && !contains(a.Privileged, name) {
					a.Privileged = append(a.Privileged, name)
				}
			}
		}
	}
	return out, nil
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}
