package correlate

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/bhd-cap/logged/internal/meta"
)

func TestPrivilegedAccountsRaiseScore(t *testing.T) {
	m := meta.New(meta.NewMemDocs(), "k")
	ctx := context.Background()
	_ = m.PutTenant(ctx, &meta.Tenant{ID: "acme", Name: "Acme"})
	_, _, _, err := m.SyncIdentities(ctx, "acme", "ad", "corp.acme.test", []meta.Identity{
		{ExternalID: "1", UPN: "da.jones@corp.acme.test", SAM: "da.jones", Enabled: true, Privileged: true, PrivilegedVia: []string{"Domain Admins"}, LastLogon: time.Now()},
		{ExternalID: "2", UPN: "pat@corp.acme.test", SAM: "pat", Enabled: true},
		{ExternalID: "3", UPN: "old.admin@corp.acme.test", SAM: "old.admin", Enabled: false, Privileged: true, PrivilegedVia: []string{"Enterprise Admins"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	x := NewIdentityIndex(m)
	for user, want := range map[string]bool{`CORP\da.jones`: true, "DA.JONES@corp.acme.test": true, "da.jones": true, "pat": false, `corp\pat`: false, "nobody": false} {
		pu, _ := x.Privileged(ctx, "acme", map[string][]string{"user": {user}})
		if (len(pu) == 1) != want {
			t.Errorf("%s: %+v", user, pu)
		}
	}
	pu, _ := x.Privileged(ctx, "acme", map[string][]string{"user": {"old.admin", "da.jones", `CORP\da.jones`}})
	if len(pu) != 2 || !pu[0].Off {
		t.Fatalf("dedupe and disabled: %+v", pu)
	}
	if s := privSentence(pu); !strings.Contains(s, "Enterprise Admins") || !strings.Contains(s, "disabled in the directory") {
		t.Fatalf("sentence: %s", s)
	}

	// an incident on a privileged account scores higher, and a later sync can change it
	c := New(m)
	in := &meta.Incident{TenantID: "acme", Status: meta.IncidentOpen, BaseSeverity: 4, Entities: map[string][]string{"user": {"pat"}}, Tactics: []string{"credential-access"}}
	rescore(in, nil, 4)
	base := in.Score
	if err := m.PutIncident(ctx, in); err != nil {
		t.Fatal(err)
	}
	_, _, _, _ = m.SyncIdentities(ctx, "acme", "ad", "corp.acme.test", []meta.Identity{{ExternalID: "2", UPN: "pat@corp.acme.test", SAM: "pat", Enabled: true, Privileged: true, PrivilegedVia: []string{"Domain Admins"}}})
	if n, err := c.RefreshIdentities(ctx, "acme"); err != nil || n != 1 {
		t.Fatalf("refresh: %d %v", n, err)
	}
	got, _ := m.GetIncident(ctx, meta.AllScope, in.ID)
	if got.Score != base+privPoints || len(got.Privileged) != 1 || got.Timeline[len(got.Timeline)-1].Kind != "identity" {
		t.Fatalf("rescored: %d vs %d %+v", got.Score, base, got.Privileged)
	}
}
