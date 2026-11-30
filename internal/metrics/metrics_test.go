package metrics

import (
	"errors"
	"net/http/httptest"
	"testing"
	"time"
)

func TestZones(t *testing.T) {
	m := NewZones("fwd", "rev", "idle")
	m.now = func() time.Time { return time.Unix(1700000000, 0) }
	m.Observe("fwd", nil)
	m.Observe("rev", nil)
	m.Observe("rev", errors.New("x"))
	m.Observe("rev", errors.New("x"))
	rec := httptest.NewRecorder()
	m.ServeHTTP(rec, httptest.NewRequest("GET", "/metrics", nil))
	want := `# HELP external_dns_fortigate_zone_sync_failures_total Failed syncs of the zone.
# TYPE external_dns_fortigate_zone_sync_failures_total counter
external_dns_fortigate_zone_sync_failures_total{zone="fwd"} 0
external_dns_fortigate_zone_sync_failures_total{zone="idle"} 0
external_dns_fortigate_zone_sync_failures_total{zone="rev"} 2
# HELP external_dns_fortigate_zone_last_sync_success Whether the last sync of the zone succeeded.
# TYPE external_dns_fortigate_zone_last_sync_success gauge
external_dns_fortigate_zone_last_sync_success{zone="fwd"} 1
external_dns_fortigate_zone_last_sync_success{zone="rev"} 0
# HELP external_dns_fortigate_zone_last_success_timestamp_seconds Time of the last successful sync of the zone.
# TYPE external_dns_fortigate_zone_last_success_timestamp_seconds gauge
external_dns_fortigate_zone_last_success_timestamp_seconds{zone="fwd"} 1700000000
external_dns_fortigate_zone_last_success_timestamp_seconds{zone="rev"} 1700000000
`
	if got := rec.Body.String(); got != want {
		t.Errorf("got:\n%s", got)
	}
}
