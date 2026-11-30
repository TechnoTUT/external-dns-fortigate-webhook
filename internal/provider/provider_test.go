package provider

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/netip"
	"reflect"
	"strings"
	"testing"

	"github.com/TechnoTUT/external-dns-fortigate-webhook/internal/endpoint"
	"github.com/TechnoTUT/external-dns-fortigate-webhook/internal/fortigate"
)

type fakeAPI struct {
	zones map[string]*fortigate.Zone
	puts  map[string]int
	fail  map[string]error // PutEntries of the zone returns the error
}

func (f *fakeAPI) GetZone(_ context.Context, name string) (*fortigate.Zone, error) {
	z := *f.zones[name]
	z.Entries = append([]fortigate.Entry(nil), z.Entries...)
	return &z, nil
}

func (f *fakeAPI) PutEntries(_ context.Context, name string, entries []fortigate.Entry) error {
	if err := f.fail[name]; err != nil {
		return err
	}
	f.zones[name].Entries = append([]fortigate.Entry(nil), entries...)
	f.puts[name]++
	return nil
}

func newFake() *fakeAPI {
	return &fakeAPI{
		puts: map[string]int{},
		zones: map[string]*fortigate.Zone{
			"svc.technotut.net": {Name: "svc.technotut.net", Domain: "svc.technotut.net", Entries: []fortigate.Entry{
				{ID: 1, Status: "enable", Type: "NS", Hostname: "@", CanonicalName: "ns1"},
				{ID: 5, Status: "enable", Type: "A", Hostname: "pa", IP: "192.168.12.22"},
			}},
			"rev10.12": {Name: "rev10.12", Domain: "12.10.in-addr.arpa", Entries: []fortigate.Entry{
				{ID: 1, Status: "enable", Type: "NS", Hostname: "@", CanonicalName: "ns1.svc.technotut.net"},
				{ID: 2, Status: "enable", Type: "PTR", IP: "10.12.9.9", Hostname: "stale.svc.technotut.net"},
			}},
		},
	}
}

func newProvider(t *testing.T, api ZoneAPI, rev ...string) *Provider {
	t.Helper()
	p := New(api, Config{ForwardZone: "svc.technotut.net", ReverseZones: rev}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err := p.Init(context.Background()); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestRecords(t *testing.T) {
	p := newProvider(t, newFake())
	eps, err := p.Records(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	want := []*endpoint.Endpoint{{DNSName: "pa.svc.technotut.net", RecordType: "A", Targets: []string{"192.168.12.22"}}}
	if !reflect.DeepEqual(eps, want) {
		t.Fatalf("got %+v", eps)
	}
}

func TestApplyChanges(t *testing.T) {
	f := newFake()
	p := newProvider(t, f, "rev10.12")
	ctx := context.Background()
	err := p.ApplyChanges(ctx, &endpoint.Changes{
		Create: []*endpoint.Endpoint{
			{DNSName: "cam1.svc.technotut.net", RecordType: "A", Targets: []string{"10.12.0.5"}},
			{DNSName: "www.svc.technotut.net", RecordType: "CNAME", Targets: []string{"cam1.svc.technotut.net."}},
			{DNSName: "outside.example.com", RecordType: "A", Targets: []string{"10.12.0.6"}},
		},
		UpdateOld: []*endpoint.Endpoint{{DNSName: "pa.svc.technotut.net", RecordType: "A", Targets: []string{"192.168.12.22"}}},
		UpdateNew: []*endpoint.Endpoint{{DNSName: "pa.svc.technotut.net", RecordType: "A", Targets: []string{"192.168.12.23"}, RecordTTL: 60}},
	})
	if err != nil {
		t.Fatal(err)
	}
	eps, _ := p.Records(ctx)
	want := []*endpoint.Endpoint{
		{DNSName: "cam1.svc.technotut.net", RecordType: "A", Targets: []string{"10.12.0.5"}},
		{DNSName: "pa.svc.technotut.net", RecordType: "A", Targets: []string{"192.168.12.23"}, RecordTTL: 60},
		{DNSName: "www.svc.technotut.net", RecordType: "CNAME", Targets: []string{"cam1.svc.technotut.net"}},
	}
	if !reflect.DeepEqual(eps, want) {
		t.Fatalf("got %+v", eps)
	}
	// NS (preserved) keeps its ID, and the webhook entries get the following IDs.
	fwd := f.zones["svc.technotut.net"].Entries
	if fwd[0].Type != "NS" || fwd[0].ID != 1 || fwd[1].ID != 2 || fwd[1].Hostname != "cam1" {
		t.Fatalf("forward entries: %+v", fwd)
	}
	for _, e := range fwd {
		if e.Type == "CNAME" && e.CanonicalName != "cam1.svc.technotut.net." {
			t.Fatalf("CNAME must be written as an FQDN with a trailing dot: %+v", e)
		}
	}
	// Reverse: only cam1 (in 10.12.0.0/16) becomes a PTR, the stale PTR is removed and NS is kept.
	rev := f.zones["rev10.12"].Entries
	if len(rev) != 2 || rev[0].Type != "NS" || rev[1].Type != "PTR" || rev[1].IP != "10.12.0.5" || rev[1].Hostname != "cam1.svc.technotut.net." {
		t.Fatalf("reverse entries: %+v", rev)
	}

	// Applying the same change again must not write.
	puts := f.puts["svc.technotut.net"]
	if err := p.ApplyChanges(ctx, &endpoint.Changes{Create: []*endpoint.Endpoint{{DNSName: "cam1.svc.technotut.net", RecordType: "A", Targets: []string{"10.12.0.5"}}}}); err != nil {
		t.Fatal(err)
	}
	if f.puts["svc.technotut.net"] != puts {
		t.Fatal("wrote although nothing changed")
	}

	// Delete
	if err := p.ApplyChanges(ctx, &endpoint.Changes{Delete: []*endpoint.Endpoint{{DNSName: "cam1.svc.technotut.net", RecordType: "A", Targets: []string{"10.12.0.5"}}}}); err != nil {
		t.Fatal(err)
	}
	if rev := f.zones["rev10.12"].Entries; len(rev) != 1 {
		t.Fatalf("PTR still present: %+v", rev)
	}
}

func TestDryRun(t *testing.T) {
	f := newFake()
	p := New(f, Config{ForwardZone: "svc.technotut.net", DryRun: true}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err := p.Init(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := p.ApplyChanges(context.Background(), &endpoint.Changes{Create: []*endpoint.Endpoint{{DNSName: "a.svc.technotut.net", RecordType: "A", Targets: []string{"10.0.0.1"}}}}); err != nil {
		t.Fatal(err)
	}
	if len(f.puts) != 0 {
		t.Fatal("wrote in dry-run mode")
	}
}

func TestAdjustEndpoints(t *testing.T) {
	p := newProvider(t, newFake())
	got := p.AdjustEndpoints([]*endpoint.Endpoint{
		{DNSName: "Cam1.SVC.technotut.net.", RecordType: "a", Targets: []string{"10.12.0.5", "bad"}, ProviderSpecific: []endpoint.ProviderSpecificProperty{{Name: "x", Value: "y"}}},
		{DNSName: "svc.technotut.net", RecordType: "A", Targets: []string{"10.0.0.1"}},
		{DNSName: "t.svc.technotut.net", RecordType: "TXT", Targets: []string{"x"}},
		{DNSName: "v6.svc.technotut.net", RecordType: "AAAA", Targets: []string{"2001:DB8::0001"}},
	})
	want := []*endpoint.Endpoint{
		{DNSName: "cam1.svc.technotut.net", RecordType: "A", Targets: []string{"10.12.0.5"}},
		{DNSName: "v6.svc.technotut.net", RecordType: "AAAA", Targets: []string{"2001:db8::1"}},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v", got)
	}
}

func TestReversePrefix(t *testing.T) {
	cases := map[string]string{
		"12.10.in-addr.arpa":               "10.12.0.0/16",
		"10.in-addr.arpa.":                 "10.0.0.0/8",
		"0.12.10.in-addr.arpa":             "10.12.0.0/24",
		"8.b.d.0.1.0.0.2.ip6.arpa":         "2001:db8::/32",
		"0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa": "2001:db8::/48",
	}
	for in, want := range cases {
		got, err := reversePrefix(in)
		if err != nil {
			t.Errorf("%s: %v", in, err)
			continue
		}
		if got != netip.MustParsePrefix(want) {
			t.Errorf("%s: got %s want %s", in, got, want)
		}
	}
	for _, bad := range []string{"svc.technotut.net", "0-25.12.10.in-addr.arpa", "256.in-addr.arpa", "1.2.3.4.in-addr.arpa", "01.in-addr.arpa"} {
		if _, err := reversePrefix(bad); err == nil {
			t.Errorf("%s: expected an error", bad)
		}
	}
}

// ptrs returns ID and name of each PTR entry, keyed by address, and fails on a repeated address or ID.
func ptrs(t *testing.T, es []fortigate.Entry) map[string]string {
	t.Helper()
	out, ids := map[string]string{}, map[int]bool{}
	for _, e := range es {
		if ids[e.ID] {
			t.Fatalf("ID %d appears twice: %+v", e.ID, es)
		}
		ids[e.ID] = true
		a, ok := ptrAddr(e)
		if !ok {
			continue
		}
		if _, dup := out[a.String()]; dup {
			t.Fatalf("address %s appears twice: %+v", a, es)
		}
		out[a.String()] = fmt.Sprintf("%d %s", e.ID, e.Hostname)
	}
	return out
}

func forward(t *testing.T, names map[string]string) recordSet {
	t.Helper()
	s := recordSet{}
	for n, ip := range names {
		typ := "A"
		if strings.Contains(ip, ":") {
			typ = "AAAA"
		}
		if err := s.add(key{n + ".svc.technotut.net", typ}, []string{ip}, 0); err != nil {
			t.Fatal(err)
		}
	}
	return s
}

func TestReverseSharedAddress(t *testing.T) {
	prefix := netip.MustParsePrefix("10.12.0.0/16")
	fwd := forward(t, map[string]string{"ai": "10.12.0.1", "dash.live": "10.12.0.1", "dmx": "10.12.0.1", "moipctl": "10.12.0.3"})

	// Nothing in the zone yet: the first name in order.
	want := map[string]string{"10.12.0.1": "1 ai.svc.technotut.net.", "10.12.0.3": "2 moipctl.svc.technotut.net."}
	if got := ptrs(t, reverseEntries(fwd, prefix, nil)); !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v", got)
	}

	// The name in the zone is kept while it is valid, with its ID.
	cur := []fortigate.Entry{{ID: 4, Status: "enable", Type: "PTR", IP: "10.12.0.1", Hostname: "dash.live.svc.technotut.net."}}
	want = map[string]string{"10.12.0.1": "4 dash.live.svc.technotut.net.", "10.12.0.3": "5 moipctl.svc.technotut.net."}
	got := reverseEntries(fwd, prefix, cur)
	if p := ptrs(t, got); !reflect.DeepEqual(p, want) {
		t.Fatalf("got %v", p)
	}
	// Stable: the result is written once.
	if !sameEntries(got, reverseEntries(fwd, prefix, got)) {
		t.Fatal("the second pass differs")
	}

	// The name in the zone is gone: another one takes over.
	delete(fwd, key{"dash.live.svc.technotut.net", "A"})
	want["10.12.0.1"] = "4 ai.svc.technotut.net."
	if p := ptrs(t, reverseEntries(fwd, prefix, got)); !reflect.DeepEqual(p, want) {
		t.Fatalf("got %v", p)
	}
}

func TestReverseKeepsIDs(t *testing.T) {
	prefix := netip.MustParsePrefix("10.12.0.0/16")
	cur := []fortigate.Entry{
		{ID: 1, Type: "NS", Hostname: "@"},
		{ID: 2, Type: "PTR", IP: "10.12.0.2", Hostname: "a.svc.technotut.net."},
		{ID: 3, Type: "PTR", IP: "10.12.0.3", Hostname: "b.svc.technotut.net."},
		{ID: 4, Type: "PTR", IP: "10.12.0.4", Hostname: "c.svc.technotut.net."},
	}
	// a is removed and 0 is new: b and c stay, and the new address does not reuse an ID.
	fwd := forward(t, map[string]string{"0": "10.12.0.9", "b": "10.12.0.3", "c": "10.12.0.4"})
	out := reverseEntries(fwd, prefix, cur)
	want := map[string]string{
		"10.12.0.9": "5 0.svc.technotut.net.",
		"10.12.0.3": "3 b.svc.technotut.net.",
		"10.12.0.4": "4 c.svc.technotut.net.",
	}
	if got := ptrs(t, out); !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v", got)
	}
	if out[0].Type != "NS" || out[0].ID != 1 {
		t.Fatalf("NS not kept: %+v", out)
	}
}

func TestReverseSharedAddressV6(t *testing.T) {
	fwd := forward(t, map[string]string{"a": "2001:db8::1", "b": "2001:db8::1"})
	cur := []fortigate.Entry{{ID: 7, Type: "PTR_V6", IPv6: "2001:DB8:0::1", Hostname: "b.svc.technotut.net."}}
	got := ptrs(t, reverseEntries(fwd, netip.MustParsePrefix("2001:db8::/32"), cur))
	if want := map[string]string{"2001:db8::1": "7 b.svc.technotut.net."}; !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v", got)
	}
}

func TestReverseFailureIsObserved(t *testing.T) {
	f := newFake()
	f.fail = map[string]error{"rev10.12": errors.New("HTTP 500")}
	got := map[string]error{}
	p := New(f, Config{ForwardZone: "svc.technotut.net", ReverseZones: []string{"rev10.12"}, Observe: func(z string, err error) { got[z] = err }},
		slog.New(slog.NewTextHandler(io.Discard, nil)))
	ctx := context.Background()
	if err := p.Init(ctx); err != nil {
		t.Fatal(err)
	}
	err := p.ApplyChanges(ctx, &endpoint.Changes{Create: []*endpoint.Endpoint{{DNSName: "a.svc.technotut.net", RecordType: "A", Targets: []string{"10.12.0.1"}}}})
	if err == nil || got["svc.technotut.net"] != nil || got["rev10.12"] == nil {
		t.Fatalf("err %v, observed %v", err, got)
	}
	for _, want := range []string{"HTTP 500", "current 2 entries, desired 2", "add [PTR|enable||0|10.12.0.1 a.svc.technotut.net]", "remove [PTR|enable||0|10.12.9.9 stale.svc.technotut.net]"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("%q not in %q", want, err)
		}
	}
	f.fail = nil
	if err := p.SyncReverse(ctx); err != nil || got["rev10.12"] != nil {
		t.Fatalf("err %v, observed %v", err, got)
	}
}
