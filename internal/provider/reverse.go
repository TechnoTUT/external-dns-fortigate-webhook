package provider

import (
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/TechnoTUT/external-dns-fortigate-webhook/internal/fortigate"
)

// reversePrefix returns the address range covered by a reverse zone name
// (for example 12.10.in-addr.arpa). Zones that are not split on octet or nibble
// boundaries (RFC 2317 classless delegation) are not supported.
func reversePrefix(domain string) (netip.Prefix, error) {
	d := normName(domain)
	switch {
	case strings.HasSuffix(d, ".in-addr.arpa"):
		labels := strings.Split(strings.TrimSuffix(d, ".in-addr.arpa"), ".")
		if len(labels) < 1 || len(labels) > 3 {
			return netip.Prefix{}, fmt.Errorf("%s: in-addr.arpa zone must have 1 to 3 labels", domain)
		}
		var b [4]byte
		for i, l := range labels {
			n, err := strconv.Atoi(l)
			if err != nil || n < 0 || n > 255 || strconv.Itoa(n) != l {
				return netip.Prefix{}, fmt.Errorf("%s: invalid octet %q", domain, l)
			}
			b[len(labels)-1-i] = byte(n)
		}
		return netip.PrefixFrom(netip.AddrFrom4(b), 8*len(labels)), nil
	case strings.HasSuffix(d, ".ip6.arpa"):
		labels := strings.Split(strings.TrimSuffix(d, ".ip6.arpa"), ".")
		if len(labels) < 1 || len(labels) > 31 {
			return netip.Prefix{}, fmt.Errorf("%s: ip6.arpa zone must have 1 to 31 labels", domain)
		}
		var b [16]byte
		for i, l := range labels {
			n, err := strconv.ParseUint(l, 16, 4)
			if err != nil || len(l) != 1 {
				return netip.Prefix{}, fmt.Errorf("%s: invalid nibble %q", domain, l)
			}
			pos := len(labels) - 1 - i // nibble position counted from the most significant
			if pos%2 == 0 {
				b[pos/2] |= byte(n) << 4
			} else {
				b[pos/2] |= byte(n)
			}
		}
		return netip.PrefixFrom(netip.AddrFrom16(b), 4*len(labels)), nil
	}
	return netip.Prefix{}, fmt.Errorf("%s: not a reverse zone", domain)
}

// reverseEntries builds the entries of a reverse zone from the forward A and AAAA records
// that fall within prefix. current is what the zone holds now.
//
// Each address gets a single PTR: FortiOS 6.2 rejects the whole table (error -6054), apparently
// when an address appears twice. If several names share an address, the name already in the zone
// is kept while it is still valid, otherwise the first name in order is used.
//
// An address keeps its entry ID, and a new address gets an ID that no current entry uses, so
// that an address never moves to an ID another entry holds. Entries other than PTR are kept
// unchanged and come first.
func reverseEntries(fwd recordSet, prefix netip.Prefix, current []fortigate.Entry) []fortigate.Entry {
	type ptr struct {
		name string // FQDN without the trailing dot
		ttl  int64
	}
	names := map[netip.Addr][]ptr{} // in name order
	for _, k := range fwd.sortedKeys() {
		if k.typ != "A" && k.typ != "AAAA" {
			continue
		}
		r := fwd[k]
		for t := range r.targets {
			a, err := netip.ParseAddr(t)
			if err != nil || !prefix.Contains(a) {
				continue
			}
			names[a] = append(names[a], ptr{k.name, r.ttl})
		}
	}

	out := preservedReverse(current)
	next := 1
	have := map[netip.Addr]fortigate.Entry{}
	for _, e := range current {
		next = max(next, e.ID+1)
		if a, ok := ptrAddr(e); ok {
			if _, dup := have[a]; !dup {
				have[a] = e
			}
		}
	}

	addrs := make([]netip.Addr, 0, len(names))
	for a := range names {
		addrs = append(addrs, a)
	}
	slices.SortFunc(addrs, netip.Addr.Compare)
	for _, a := range addrs {
		chosen := names[a][0]
		old, exists := have[a]
		id := old.ID
		if exists {
			for _, c := range names[a] {
				if c.name == normName(old.Hostname) {
					chosen = c
					break
				}
			}
		} else {
			id = next
			next++
		}
		// FortiOS appends the reverse zone to a hostname without a trailing dot
		// (cam1.svc.technotut.net.12.10.in-addr.arpa), so write an FQDN.
		e := fortigate.Entry{ID: id, Status: "enable", TTL: chosen.ttl, Hostname: chosen.name + "."}
		if a.Is4() {
			e.Type, e.IP = "PTR", a.String()
		} else {
			e.Type, e.IPv6 = "PTR_V6", a.String()
		}
		out = append(out, e)
	}
	return out
}

// ptrAddr returns the address of a PTR or PTR_V6 entry.
func ptrAddr(e fortigate.Entry) (netip.Addr, bool) {
	var s string
	switch strings.ToUpper(e.Type) {
	case "PTR":
		s = e.IP
	case "PTR_V6":
		s = e.IPv6
	default:
		return netip.Addr{}, false
	}
	a, err := netip.ParseAddr(strings.TrimSpace(s))
	return a, err == nil
}

// preservedReverse returns the entries of a reverse zone that are not PTR records.
func preservedReverse(entries []fortigate.Entry) []fortigate.Entry {
	var preserved []fortigate.Entry
	for _, e := range entries {
		switch strings.ToUpper(e.Type) {
		case "PTR", "PTR_V6":
		default:
			preserved = append(preserved, e)
		}
	}
	return preserved
}
