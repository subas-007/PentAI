package scope

import (
	"context"
	"net/netip"
	"slices"
	"testing"
)

// Addrs hands the sandbox the addresses a name resolved to when the scope was checked, so
// the egress rules allow exactly those addresses.
func TestPinnedAddrsAreTheAddressesTheNameResolvedTo(t *testing.T) {
	s := mustScope(t, "app.example.com", "10.0.0.0/24")
	pinned, err := s.PinHost(context.Background(), "app.example.com", fakeResolver{answers: map[string][]netip.Addr{
		"app.example.com": {addr("10.0.0.7"), addr("10.0.0.8")},
	}})
	if err != nil {
		t.Fatal(err)
	}
	want := []netip.Addr{addr("10.0.0.7"), addr("10.0.0.8")}
	if got := pinned.Addrs(); !slices.Equal(got, want) {
		t.Fatalf("Addrs = %v, want %v", got, want)
	}
}
