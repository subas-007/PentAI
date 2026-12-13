package main

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"testing"

	"pentagi/backend/internal/sandbox"
	"pentagi/backend/internal/scope"
)

// fakeLookup answers name lookups from a table, so these tests never touch DNS.
type fakeLookup map[string][]netip.Addr

func (f fakeLookup) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	addrs, ok := f[host]
	if !ok {
		return nil, errors.New("no such host")
	}
	return addrs, nil
}

// A name is only pinned when the addresses it resolves to sit inside an address or block entry,
// so every scope in these tests carries 192.0.2.0/24.
func TestScopeEntriesBecomeEgressAsWritten(t *testing.T) {
	entries := []string{"10.0.0.5", "10.0.1.0/24", "192.0.2.0/24", "lab.example.com"}
	sc, err := scope.Parse(entries)
	if err != nil {
		t.Fatal(err)
	}
	lookup := fakeLookup{"lab.example.com": {netip.MustParseAddr("192.0.2.7")}}
	var eg sandbox.Egress
	for _, entry := range entries {
		if err := addScopeEntry(context.Background(), &eg, sc, entry, lookup); err != nil {
			t.Fatalf("addScopeEntry(%q) = %v", entry, err)
		}
	}
	wantAllow := []netip.Prefix{
		netip.MustParsePrefix("10.0.0.5/32"),
		netip.MustParsePrefix("10.0.1.0/24"),
		netip.MustParsePrefix("192.0.2.0/24"),
	}
	if !slices.Equal(eg.Allow, wantAllow) {
		t.Fatalf("allowances = %v, want %v", eg.Allow, wantAllow)
	}
	if len(eg.Pins) != 1 || !slices.Equal(eg.Pins[0].Addrs(), []netip.Addr{netip.MustParseAddr("192.0.2.7")}) {
		t.Fatalf("pins = %v, want lab.example.com at 192.0.2.7", eg.Pins)
	}
}

func TestScopeEntriesThatCannotBeEgressAreRefused(t *testing.T) {
	cases := []struct {
		name   string
		entry  string
		lookup fakeLookup
	}{
		{name: "wildcard", entry: "*.example.com"},
		{name: "IPv6 address", entry: "2001:db8::1"},
		{name: "IPv6 block", entry: "2001:db8::/32"},
		{name: "name that resolves outside the scope", entry: "lab.example.com",
			lookup: fakeLookup{"lab.example.com": {netip.MustParseAddr("198.51.100.9")}}},
		{name: "name that does not resolve", entry: "lab.example.com"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			sc, err := scope.Parse([]string{"192.0.2.0/24", tc.entry})
			if err != nil {
				t.Fatalf("scope.Parse = %v; the case must reach addScopeEntry", err)
			}
			var eg sandbox.Egress
			if err := addScopeEntry(context.Background(), &eg, sc, tc.entry, tc.lookup); err == nil {
				t.Fatalf("addScopeEntry(%q) = nil, want a refusal (allow=%v pins=%v)", tc.entry, eg.Allow, eg.Pins)
			}
		})
	}
}
