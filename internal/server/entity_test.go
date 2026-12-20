package server

import "testing"

// An entity with no related alerts must return "alerts": [] rather than null;
// the dashboard's entity page reads alerts.length and went blank on null.
func TestEntityWithoutAlertsReturnsEmptyList(t *testing.T) {
	e := setup(t)
	admin := e.login("admin@bh.test")
	code, d := admin.do("GET", "/api/v1/tenants/acme/entities/ip/10.75.75.15", nil)
	if code != 200 {
		t.Fatalf("entity: %d %v", code, d)
	}
	alerts, ok := d["alerts"].([]any)
	if !ok {
		t.Fatalf("alerts = %#v, want an empty JSON array", d["alerts"])
	}
	if len(alerts) != 0 {
		t.Fatalf("alerts = %v, want none", alerts)
	}
}
