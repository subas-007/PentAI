package sandbox

import (
	"errors"
	"net"
	"net/netip"
	"slices"
	"testing"
)

func prefixOf(t *testing.T, s string) netip.Prefix {
	t.Helper()
	p, err := netip.ParsePrefix(s)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// The control plane is every network the backend is attached to. Loopback is skipped,
// because the backend's own loopback is not reachable from another network namespace.
func TestControlPlaneIsTheNetworksTheBackendIsOn(t *testing.T) {
	addrs := []net.Addr{
		&net.IPNet{IP: net.IPv4(172, 20, 0, 5), Mask: net.CIDRMask(16, 32)},
		&net.IPNet{IP: net.IPv4(127, 0, 0, 1), Mask: net.CIDRMask(8, 32)},
		&net.IPNet{IP: net.ParseIP("fd00::5"), Mask: net.CIDRMask(64, 128)},
	}
	got, err := ControlPlane(addrs)
	if err != nil {
		t.Fatal(err)
	}
	want := []netip.Prefix{prefixOf(t, "172.20.0.0/16"), prefixOf(t, "fd00::/64")}
	if !slices.Equal(got, want) {
		t.Fatalf("ControlPlane = %v, want %v", got, want)
	}
}

func TestControlPlaneRefusesAnAddressWithNoPrefixLength(t *testing.T) {
	// A mask with no bits would make the control plane 0.0.0.0/0, which would block every
	// flow. It must be refused, not turned into an unusable list.
	_, err := ControlPlane([]net.Addr{&net.IPNet{IP: net.IPv4(172, 20, 0, 5), Mask: net.IPMask{}}})
	if err == nil {
		t.Fatal("ControlPlane accepted a mask with no length")
	}
}

// A mask longer than the address allows gives no prefix at all. Dropping that network from
// the control plane would make it silently reachable, so it is an error.
func TestControlPlaneRefusesAMaskThatDoesNotFitItsAddress(t *testing.T) {
	_, err := ControlPlane([]net.Addr{&net.IPNet{IP: net.IPv4(10, 0, 0, 5), Mask: net.CIDRMask(120, 128)}})
	if err == nil {
		t.Fatal("ControlPlane accepted a mask that does not fit its address")
	}
}

// A backend with no network besides loopback has no control plane to deny. Refusing
// the empty list keeps a misconfigured backend from starting unprotected.
func TestControlPlaneRefusesAListWithNoNetworks(t *testing.T) {
	_, err := ControlPlane([]net.Addr{&net.IPNet{IP: net.IPv4(127, 0, 0, 1), Mask: net.CIDRMask(8, 32)}})
	if !errors.Is(err, ErrNoControlPlane) {
		t.Fatalf("ControlPlane with loopback only = %v, want ErrNoControlPlane", err)
	}
}

func TestCheckAllowanceRefusesAnythingOverlappingTheControlPlane(t *testing.T) {
	controlPlane := []netip.Prefix{prefixOf(t, "172.20.0.0/16")}
	for _, bad := range []string{"172.20.0.5/32", "172.20.0.0/16", "172.0.0.0/8"} {
		if _, err := checkAllowance(prefixOf(t, bad), controlPlane); !errors.Is(err, ErrEgressControlPlane) {
			t.Errorf("checkAllowance(%s) = %v, want ErrEgressControlPlane", bad, err)
		}
	}
	if _, err := checkAllowance(prefixOf(t, "172.21.0.5/32"), controlPlane); err != nil {
		t.Errorf("a host beside the control plane = %v, want it allowed", err)
	}
}

func TestCheckAllowanceRefusesWideReservedAndMappedPrefixes(t *testing.T) {
	for _, bad := range []string{
		"0.0.0.0/0",           // matches every address
		"::/0",                // matches every IPv6 address
		"169.254.169.254/32",  // cloud metadata
		"127.0.0.1/32",        // the host's loopback
		"::ffff:10.0.0.1/128", // IPv4-mapped; the same host through another spelling
	} {
		if _, err := checkAllowance(prefixOf(t, bad), nil); !errors.Is(err, ErrBadAllowance) {
			t.Errorf("checkAllowance(%s) = %v, want ErrBadAllowance", bad, err)
		}
	}
}

func TestCheckAllowanceReturnsTheMaskedPrefix(t *testing.T) {
	got, err := checkAllowance(prefixOf(t, "203.0.113.7/24"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if got != prefixOf(t, "203.0.113.0/24") {
		t.Fatalf("checkAllowance = %v, want the masked 203.0.113.0/24", got)
	}
}

func TestGatewayEnvRendersTheAllowAndDenyLists(t *testing.T) {
	env := gatewayEnv(
		[]netip.Prefix{prefixOf(t, "203.0.113.7/32"), prefixOf(t, "198.51.100.0/24")},
		[]netip.Prefix{prefixOf(t, "172.20.0.0/16")},
	)
	want := []string{"EGRESS_ALLOW=203.0.113.7/32,198.51.100.0/24", "EGRESS_DENY=172.20.0.0/16"}
	if !slices.Equal(env, want) {
		t.Fatalf("gatewayEnv = %q, want %q", env, want)
	}
	if empty := gatewayEnv(nil, nil); !slices.Equal(empty, []string{"EGRESS_ALLOW=", "EGRESS_DENY="}) {
		t.Fatalf("gatewayEnv with no rules = %q, want both lists empty", empty)
	}
}
