package connectors

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bhd-cap/logged/internal/meta"
	"github.com/bhd-cap/logged/internal/parse"
	"github.com/bhd-cap/logged/internal/schema"
)

type sink struct {
	mu  sync.Mutex
	got map[string][]schema.Event
}

func (s *sink) submit(t string, evs []schema.Event) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.got[t] = append(s.got[t], evs...)
	return len(evs), nil
}

func run(t *testing.T, typ string, tenant string, cfg, secrets, tmap map[string]string) (*sink, *meta.Connector) {
	t.Helper()
	m := meta.New(meta.NewMemDocs(), "k")
	c := &meta.Connector{Type: typ, Name: typ, Enabled: true, TenantID: tenant, Config: cfg, TenantMap: tmap}
	if err := m.SetConnectorSecrets(c, secrets); err != nil {
		t.Fatal(err)
	}
	if err := m.PutConnector(context.Background(), c); err != nil {
		t.Fatal(err)
	}
	s := &sink{got: map[string][]schema.Event{}}
	sch := NewScheduler(m, s.submit, parse.New())
	if err := sch.RunOnce(context.Background(), c); err != nil {
		t.Fatalf("%s run: %v", typ, err)
	}
	out, _ := m.GetConnector(context.Background(), meta.AllScope, c.ID)
	return s, out
}

func TestSentinelOneRoutingAndPaging(t *testing.T) {
	var calls int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "ApiToken tok" {
			w.WriteHeader(401)
			return
		}
		calls++
		threat := func(id, site, mit string) map[string]any {
			return map[string]any{"id": id,
				"threatInfo":         map[string]any{"threatName": "evil.exe", "confidenceLevel": "malicious", "mitigationStatus": mit, "sha256": "ABC", "createdAt": fx(0), "updatedAt": fx(5), "classification": "Ransomware"},
				"agentRealtimeInfo":  map[string]any{"agentComputerName": "WS-" + id, "siteId": site, "siteName": "Site " + site},
				"agentDetectionInfo": map[string]any{"agentIpV4": "10.0.0.5", "agentLastLoggedInUserName": "CORP\\jdoe"},
				"indicators":         []any{map[string]any{"tactics": []any{map[string]any{"name": "Impact", "techniques": []any{map[string]any{"name": "T1486"}}}}}},
			}
		}
		if r.URL.Query().Get("cursor") == "" {
			json.NewEncoder(w).Encode(map[string]any{"data": []any{threat("1", "s-acme", "not_mitigated"), threat("2", "s-unknown", "mitigated")}, "pagination": map[string]any{"nextCursor": "c2"}})
			return
		}
		json.NewEncoder(w).Encode(map[string]any{"data": []any{threat("3", "s-acme", "mitigated")}, "pagination": map[string]any{"nextCursor": nil}})
	}))
	defer srv.Close()
	s, c := run(t, "sentinelone", "", map[string]string{"base_url": srv.URL}, map[string]string{"api_token": "tok"}, map[string]string{"s-acme": "acme"})
	if calls != 2 || len(s.got["acme"]) != 2 {
		t.Fatalf("calls=%d acme=%d", calls, len(s.got["acme"]))
	}
	e := s.got["acme"][0]
	if e.Severity != schema.SevCritical || e.Host != "WS-1" || e.FileHash != "ABC" || e.Attrs["mitre_technique"] != "T1486" || e.Attrs["org_id"] != "s-acme" {
		t.Fatalf("%+v", e)
	}
	if c.UnmappedOrgs["s-unknown"] != "Site s-unknown" || c.LastCount != 2 || c.Checkpoint != fx(5) || c.LastError != "" {
		t.Fatalf("connector state %+v", c)
	}
}

func TestHuntress(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u, p, _ := r.BasicAuth()
		if u != "k" || p != "s" {
			w.WriteHeader(401)
			return
		}
		switch {
		case r.URL.Path == "/v1/organizations":
			json.NewEncoder(w).Encode(map[string]any{"organizations": []any{map[string]any{"id": 42, "name": "Acme Corp"}}, "pagination": map[string]any{}})
		case r.URL.Path == "/v1/agents/7":
			json.NewEncoder(w).Encode(map[string]any{"agent": map[string]any{"hostname": "ACME-DC01"}})
		case r.URL.Path == "/v1/incident_reports":
			json.NewEncoder(w).Encode(map[string]any{"incident_reports": []any{
				map[string]any{"id": 9001, "organization_id": 42, "agent_id": 7, "severity": "critical", "status": "sent", "platform": "windows",
					"subject": "CRITICAL - Incident on ACME-DC01 (Acme Corp)", "summary": "Cobalt Strike beacon", "sent_at": fx(-60), "updated_at": fx(-50),
					"indicator_types": []any{"process_detections", "footholds"}},
			}, "pagination": map[string]any{}})
		default:
			w.WriteHeader(404)
		}
	}))
	defer srv.Close()
	s, c := run(t, "huntress", "", map[string]string{"base_url": srv.URL}, map[string]string{"api_key": "k", "api_secret": "s"}, map[string]string{"42": "acme"})
	if len(s.got["acme"]) != 1 {
		t.Fatalf("got %v err=%s", s.got, c.LastError)
	}
	e := s.got["acme"][0]
	if e.Severity != schema.SevCritical || e.Host != "ACME-DC01" || e.Category != schema.CatAlert || e.Attrs["org_name"] != "Acme Corp" || e.Attrs["alert_id"] != "9001" {
		t.Fatalf("%+v", e)
	}
}

func TestNinjaOne(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/ws/oauth/token":
			b, _ := io.ReadAll(r.Body)
			if !strings.Contains(string(b), "client_secret=sec") {
				w.WriteHeader(401)
				return
			}
			json.NewEncoder(w).Encode(map[string]any{"access_token": "at", "expires_in": 3600})
		case "/v2/organizations":
			json.NewEncoder(w).Encode([]any{map[string]any{"id": 5, "name": "Acme"}})
		case "/v2/devices":
			json.NewEncoder(w).Encode([]any{map[string]any{"id": 77, "organizationId": 5, "systemName": "ACME-LT-01", "nodeClass": "WINDOWS_WORKSTATION"}})
		case "/v2/activities":
			if r.Header.Get("Authorization") != "Bearer at" {
				w.WriteHeader(401)
				return
			}
			json.NewEncoder(w).Encode(map[string]any{"lastActivityId": 101, "activities": []any{
				map[string]any{"id": 101, "activityTime": 1766044800.5, "deviceId": 77, "severity": "MAJOR", "activityType": "ANTIVIRUS", "statusCode": "ANTIVIRUS_THREAT_QUARANTINED", "subject": "Trojan.Agent quarantined"},
				map[string]any{"id": 100, "activityTime": 1766044700, "deviceId": 77, "severity": "MINOR", "activityType": "CONDITION", "statusCode": "TRIGGERED", "message": "CPU > 90%"},
			}})
		}
	}))
	defer srv.Close()
	s, c := run(t, "ninjaone", "", map[string]string{"base_url": srv.URL, "client_id": "cid"}, map[string]string{"client_secret": "sec"}, map[string]string{"5": "acme"})
	if len(s.got["acme"]) != 2 || c.Checkpoint != "101" {
		t.Fatalf("got %d cp=%s err=%s", len(s.got["acme"]), c.Checkpoint, c.LastError)
	}
	var av *schema.Event
	for i := range s.got["acme"] {
		if s.got["acme"][i].Category == schema.CatAlert {
			av = &s.got["acme"][i]
		}
	}
	if av == nil || av.Host != "ACME-LT-01" || av.Attrs["mitigation_status"] != "mitigated" || av.Severity != schema.SevHigh {
		t.Fatalf("%+v", av)
	}
}

func TestEntraAndDefender(t *testing.T) {
	var srvURL string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/oauth2/v2.0/token"):
			if !strings.Contains(r.URL.Path, "/dir-123/") {
				w.WriteHeader(400)
				return
			}
			json.NewEncoder(w).Encode(map[string]any{"access_token": "gt", "expires_in": 3600})
		case r.URL.Path == "/v1.0/auditLogs/signIns":
			if r.URL.Query().Get("$skiptoken") == "" {
				json.NewEncoder(w).Encode(map[string]any{"value": []any{
					map[string]any{"id": "s1", "createdDateTime": fx(0), "userPrincipalName": "jdoe@acme.com", "ipAddress": "203.0.113.7", "appDisplayName": "Office 365",
						"clientAppUsed": "Browser", "riskLevelDuringSignIn": "high", "status": map[string]any{"errorCode": 0},
						"location": map[string]any{"city": "Bucharest", "countryOrRegion": "RO", "geoCoordinates": map[string]any{"latitude": 44.43, "longitude": 26.1}}},
				}, "@odata.nextLink": srvURL + "/v1.0/auditLogs/signIns?$skiptoken=x"})
				return
			}
			json.NewEncoder(w).Encode(map[string]any{"value": []any{
				map[string]any{"id": "s2", "createdDateTime": fx(1), "userPrincipalName": "jdoe@acme.com", "ipAddress": "203.0.113.7", "status": map[string]any{"errorCode": 50126, "failureReason": "Invalid username or password"}},
				map[string]any{"id": "s3", "createdDateTime": fx(2), "userPrincipalName": "jdoe@acme.com", "status": map[string]any{"errorCode": 50074}},
			}})
		case r.URL.Path == "/v1.0/auditLogs/directoryAudits":
			json.NewEncoder(w).Encode(map[string]any{"value": []any{map[string]any{"id": "a1", "activityDateTime": fx(3), "activityDisplayName": "Add member to role",
				"category": "RoleManagement", "result": "success", "initiatedBy": map[string]any{"user": map[string]any{"userPrincipalName": "admin@acme.com"}},
				"targetResources": []any{map[string]any{"type": "User", "userPrincipalName": "mallory@acme.com"}, map[string]any{"type": "Role", "displayName": "Global Administrator",
					"modifiedProperties": []any{map[string]any{"displayName": "Role.DisplayName", "newValue": "\"Global Administrator\""}}}}}}})
		case r.URL.Path == "/v1.0/security/alerts_v2":
			json.NewEncoder(w).Encode(map[string]any{"value": []any{map[string]any{"id": "da1", "title": "Suspicious inbox forwarding rule", "severity": "high", "status": "new",
				"serviceSource": "microsoftDefenderForOffice365", "category": "Exfiltration", "createdDateTime": fx(4), "lastUpdateDateTime": fx(4),
				"mitreTechniques": []any{"T1114.003"}, "evidence": []any{map[string]any{"userAccount": map[string]any{"userPrincipalName": "jdoe@acme.com"}}}}}})
		}
	}))
	srvURL = srv.URL
	defer srv.Close()
	s, c := run(t, "entra_id", "acme", map[string]string{"directory_id": "dir-123", "client_id": "app", "graph_url": srv.URL, "login_url": srv.URL}, map[string]string{"client_secret": "x"}, nil)
	got := s.got["acme"]
	if len(got) != 5 || c.LastError != "" {
		t.Fatalf("got %d err=%s", len(got), c.LastError)
	}
	by := map[string]schema.Event{}
	for _, e := range got {
		if e.SourceType == "m365_defender" {
			by["alert"] = e
		} else {
			by[e.Outcome+e.Category] = e
		}
	}
	ok := by["successauthentication"]
	if ok.SrcCountry != "RO" || ok.Attrs["geo_lat"] != "44.43" || ok.Attrs["risk_level"] != "high" {
		t.Fatalf("%+v", ok)
	}
	if f := by["failureauthentication"]; f.Attrs["result_code"] != "50126" {
		t.Fatalf("%+v", f)
	}
	if it := by["unknownauthentication"]; !it.HasTag("interrupted") {
		t.Fatalf("interrupt: %+v", it)
	}
	if iam := by["successiam"]; iam.Action != "add member to role" || iam.TargetUser != "mallory@acme.com" || iam.Attrs["role"] != "Global Administrator" {
		t.Fatalf("%+v", iam)
	}
	if a := by["alert"]; a.Severity != schema.SevHigh || a.User != "jdoe@acme.com" || a.Category != schema.CatAlert {
		t.Fatalf("%+v", a)
	}
	var cp entraCheckpoint
	_ = json.Unmarshal([]byte(c.Checkpoint), &cp)
	if !cp.SignIns.Equal(fxTime(2)) {
		t.Fatalf("checkpoint %+v", cp)
	}
}

func TestZabbixTagAndGroupRouting(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req map[string]any
		json.NewDecoder(r.Body).Decode(&req)
		if r.Header.Get("Authorization") != "Bearer zt" {
			json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "error": map[string]any{"code": -32602, "message": "Not authorized"}, "id": req["id"]})
			return
		}
		var result any
		switch req["method"] {
		case "host.get":
			result = []any{map[string]any{"hostid": "2", "hostgroups": []any{map[string]any{"name": "Globex/Servers"}}}}
		case "event.get":
			result = []any{
				map[string]any{"eventid": "11", "clock": "1766044800", "value": "1", "severity": "4", "name": "Disk full on /", "hosts": []any{map[string]any{"hostid": "1", "host": "acme-db"}}, "tags": []any{map[string]any{"tag": "client", "value": "ACME"}}},
				map[string]any{"eventid": "12", "clock": "1766044900", "value": "1", "severity": "5", "name": "Host unreachable", "hosts": []any{map[string]any{"hostid": "2", "host": "gx-web"}}, "tags": []any{}},
			}
		}
		json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "result": result, "id": req["id"]})
	}))
	defer srv.Close()
	s, c := run(t, "zabbix", "", map[string]string{"url": srv.URL}, map[string]string{"api_token": "zt"}, map[string]string{"ACME": "acme", "Globex": "globex"})
	if len(s.got["acme"]) != 1 || len(s.got["globex"]) != 1 || c.Checkpoint != "12" {
		t.Fatalf("got %v cp=%s err=%s", s.got, c.Checkpoint, c.LastError)
	}
	if e := s.got["globex"][0]; e.Severity != schema.SevCritical || e.Host != "gx-web" || e.Category != schema.CatMonitoring {
		t.Fatalf("%+v", e)
	}
}

func TestHarmonySkipsBulkAndRoutesScopes(t *testing.T) {
	pages := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/auth/external":
			json.NewEncoder(w).Encode(map[string]any{"success": true, "data": map[string]any{"token": "ht", "expiresIn": 1800}})
		case "/app/hec-api/v1.0/event/query":
			if r.Header.Get("Authorization") != "Bearer ht" || r.Header.Get("x-av-req-id") == "" {
				w.WriteHeader(401)
				return
			}
			pages++
			// same scrollId every page, like the live API
			data := []any{}
			if pages == 1 {
				data = []any{
					map[string]any{"eventId": "e1", "customerId": "farm:acme", "type": "phishing", "state": "detected", "severity": "4", "eventCreated": time.Now().UTC().Add(-time.Hour).Format(time.RFC3339), "senderAddress": "ceo@evil.example", "saas": "office365_emails", "description": "Phishing email to jdoe"},
					map[string]any{"eventId": "e2", "customerId": "farm:acme", "type": "graymail", "state": "new", "severity": "4", "eventCreated": time.Now().UTC().Add(-time.Hour).Format(time.RFC3339)},
				}
			}
			json.NewEncoder(w).Encode(map[string]any{"responseEnvelope": map[string]any{"responseCode": 200, "recordsNumber": 2, "scrollId": "same"}, "responseData": data})
		}
	}))
	defer srv.Close()
	s, c := run(t, "harmony_email", "", map[string]string{"gateway_url": srv.URL, "auth_url": srv.URL + "/auth/external", "client_id": "cid"}, map[string]string{"access_key": "ak"}, map[string]string{"farm:acme": "acme"})
	if len(s.got["acme"]) != 1 || c.LastError != "" {
		t.Fatalf("got %d err=%s", len(s.got["acme"]), c.LastError)
	}
	if e := s.got["acme"][0]; e.Category != schema.CatAlert || e.Attrs["sender_domain"] != "evil.example" || e.Severity != schema.SevHigh {
		t.Fatalf("%+v", e)
	}
}

func TestRegistryHasAllConnectors(t *testing.T) {
	want := []string{"sentinelone", "huntress", "ninjaone", "harmony_email", "entra_id", "zabbix", "generic_http", "crowdstrike", "cloudflare", "duo", "google_workspace", "okta"}
	for _, w := range want {
		if _, ok := Lookup(w); !ok {
			t.Errorf("missing connector %s", w)
		}
	}
}

// Fixture times are recent on purpose: on a first run connectors only look
// back 24 hours, so fixed dates would start failing a day after they were written.
var fxBase = time.Now().UTC().Add(-3 * time.Hour).Truncate(time.Minute)

func fxTime(m int) time.Time { return fxBase.Add(time.Duration(m) * time.Minute) }

// fx is a fixture timestamp m minutes after fxBase.
func fx(m int) string { return fxTime(m).Format(time.RFC3339) }
