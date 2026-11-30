// Package metrics keeps the outcome of zone syncs and serves it in the Prometheus text format.
package metrics

import (
	"fmt"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"
)

type zone struct {
	synced      bool
	up          bool
	failures    uint64
	lastSuccess time.Time
}

// Zones holds the state of each zone.
type Zones struct {
	mu  sync.Mutex
	z   map[string]*zone
	now func() time.Time
}

// NewZones creates the state for the given zones.
func NewZones(names ...string) *Zones {
	m := &Zones{z: map[string]*zone{}, now: time.Now}
	for _, n := range names {
		m.z[n] = &zone{}
	}
	return m
}

// Observe records the outcome of a sync. err is nil when the zone is up to date.
func (m *Zones) Observe(name string, err error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	z := m.z[name]
	if z == nil {
		z = &zone{}
		m.z[name] = z
	}
	z.synced = true
	z.up = err == nil
	if err != nil {
		z.failures++
		return
	}
	z.lastSuccess = m.now()
}

// ServeHTTP writes the metrics. A zone that has not been synced yet has no
// last_sync_success and last_success_timestamp.
func (m *Zones) ServeHTTP(w http.ResponseWriter, _ *http.Request) {
	m.mu.Lock()
	defer m.mu.Unlock()
	names := make([]string, 0, len(m.z))
	for n := range m.z {
		names = append(names, n)
	}
	sort.Strings(names)
	var b strings.Builder
	family := func(name, typ, help string, value func(*zone) (string, bool)) {
		fmt.Fprintf(&b, "# HELP %s %s\n# TYPE %s %s\n", name, help, name, typ)
		for _, n := range names {
			if v, ok := value(m.z[n]); ok {
				fmt.Fprintf(&b, "%s{zone=%q} %s\n", name, n, v)
			}
		}
	}
	const p = "external_dns_fortigate_zone_"
	family(p+"sync_failures_total", "counter", "Failed syncs of the zone.", func(z *zone) (string, bool) {
		return fmt.Sprint(z.failures), true
	})
	family(p+"last_sync_success", "gauge", "Whether the last sync of the zone succeeded.", func(z *zone) (string, bool) {
		if z.up {
			return "1", true
		}
		return "0", z.synced
	})
	family(p+"last_success_timestamp_seconds", "gauge", "Time of the last successful sync of the zone.", func(z *zone) (string, bool) {
		return fmt.Sprint(z.lastSuccess.Unix()), !z.lastSuccess.IsZero()
	})
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	_, _ = w.Write([]byte(b.String()))
}
