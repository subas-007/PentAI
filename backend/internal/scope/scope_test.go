package scope

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"testing"
)

// fakeResolver answers from a map, and fails every lookup when err is set.
type fakeResolver struct {
	answers map[string][]netip.Addr
	err     error
}

func (f fakeResolver) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	if f.err != nil {
		return nil, f.err
	}
	return f.answers[host], nil
}

func mustScope(t *testing.T, entries ...string) Scope {
	t.Helper()
	s, err := Parse(entries)
	if err != nil {
		t.Fatalf("Parse(%q) = %v", entries, err)
	}
	return s
}

func addr(s string) netip.Addr { return netip.MustParseAddr(s) }

var labEntries = []string{"10.0.0.5", "10.0.1.0/24", "app.example.com", "*.lab.example.com"}

func TestParseRefusesEntriesThatReachTheHostOrLinkLocal(t *testing.T) {
	for _, entry := range []string{
		"127.0.0.1", "127.0.0.0/8", "0.0.0.0/0", "::1", "::/0", "169.254.169.254",
		"fe80::/64", "fe80::1%eth0", "224.0.0.0/4", "::ffff:10.0.0.0/104",
		"0.0.0.0", "0.1.2.3", "::", "ff02::1", "ff00::/8",
		"100.100.100.200", "fd00:ec2::254", "240.0.0.0/4", "255.255.255.255", "::/96", "64:ff9b::/96",
		"localhost", "*.localhost", "app.localhost",
		"10.0.0.0/33", "*", "*.", "bad..name", "app.example.com:443",
	} {
		if _, err := Parse([]string{entry}); err == nil {
			t.Errorf("Parse(%q) = nil error, want a refusal", entry)
		}
	}
}

func TestContainsAllowsInScopeTargets(t *testing.T) {
	s := mustScope(t, labEntries...)
	for _, target := range []string{
		"10.0.0.5", "10.0.1.200", "::ffff:10.0.0.5",
		"app.example.com", "APP.example.com", "app.example.com.",
		"db.lab.example.com",
	} {
		if err := s.Contains(target); err != nil {
			t.Errorf("Contains(%q) = %v, want nil", target, err)
		}
	}
}

func TestContainsRefusesOutOfScopeTargets(t *testing.T) {
	s := mustScope(t, labEntries...)
	for _, target := range []string{
		"10.0.0.6", "10.0.0.50", "10.0.2.1", "127.0.0.1", "169.254.169.254", "::1",
		"example.com", "lab.example.com", "evil.app.example.com", "app.example.com.evil.com",
		"localhost",
	} {
		if err := s.Contains(target); !errors.Is(err, ErrOutOfScope) {
			t.Errorf("Contains(%q) = %v, want ErrOutOfScope", target, err)
		}
	}
}

func TestContainsRefusesInjectedOrAmbiguousTargets(t *testing.T) {
	s := mustScope(t, labEntries...)
	for _, target := range []string{
		"2130706433", "0x7f000001", "0x7f.1", "0177.0.0.1", "010.0.0.5", "10.0.0.5.",
		"10.0.0.5;id", "10.0.0.5 && id", "$(id)", "`id`", "app.example.com|id",
		"app.example.com:443", "user@app.example.com", "[::1]", "app.example.com/path",
		"*.lab.example.com", "app_example.com", "-x.example.com", "x..example.com",
		"fe80::1%eth0", "app.example.coK",
	} {
		if err := s.Contains(target); !errors.Is(err, ErrInvalidTarget) {
			t.Errorf("Contains(%q) = %v, want ErrInvalidTarget", target, err)
		}
	}
}

func TestContainsHandlesIPv6Prefixes(t *testing.T) {
	s := mustScope(t, "2001:db8::/32")
	if err := s.Contains("2001:db8::1"); err != nil {
		t.Errorf("Contains(in-scope IPv6) = %v, want nil", err)
	}
	if err := s.Contains("2001:db9::1"); !errors.Is(err, ErrOutOfScope) {
		t.Errorf("Contains(out-of-scope IPv6) = %v, want ErrOutOfScope", err)
	}
}

func TestContainsRefusesOverlongNames(t *testing.T) {
	s := mustScope(t, labEntries...)
	for _, target := range []string{
		"", strings.Repeat("a", 64) + ".example.com", strings.Repeat("a.", 127) + "com",
	} {
		if err := s.Contains(target); !errors.Is(err, ErrInvalidTarget) {
			t.Errorf("Contains(name of length %d) = %v, want ErrInvalidTarget", len(target), err)
		}
	}
}

func TestEmptyScopeRefusesEverything(t *testing.T) {
	s := mustScope(t)
	for _, target := range []string{"10.0.0.5", "app.example.com"} {
		if err := s.Contains(target); !errors.Is(err, ErrOutOfScope) {
			t.Errorf("empty scope Contains(%q) = %v, want ErrOutOfScope", target, err)
		}
	}
}

func TestPinHostAcceptsNamesWhoseAddressesAreInScope(t *testing.T) {
	s := mustScope(t, "10.0.0.5", "app.example.com")
	r := fakeResolver{answers: map[string][]netip.Addr{"app.example.com": {addr("10.0.0.5")}}}
	if _, err := s.PinHost(context.Background(), "app.example.com", r); err != nil {
		t.Fatalf("PinHost = %v, want nil", err)
	}
}

func TestPinHostRefusesAddressOutsideScope(t *testing.T) {
	s := mustScope(t, "10.0.0.5", "app.example.com")
	r := fakeResolver{answers: map[string][]netip.Addr{
		"app.example.com": {addr("10.0.0.5"), addr("192.0.2.9")},
	}}
	if _, err := s.PinHost(context.Background(), "app.example.com", r); !errors.Is(err, ErrOutOfScope) {
		t.Fatalf("PinHost = %v, want ErrOutOfScope", err)
	}
}

func TestPinHostRefusesNamesOutsideScopeAndAddressLiterals(t *testing.T) {
	s := mustScope(t, "10.0.0.5")
	r := fakeResolver{answers: map[string][]netip.Addr{"evil.example.com": {addr("10.0.0.5")}}}
	if _, err := s.PinHost(context.Background(), "evil.example.com", r); !errors.Is(err, ErrOutOfScope) {
		t.Errorf("PinHost(name outside scope) = %v, want ErrOutOfScope", err)
	}
	if _, err := s.PinHost(context.Background(), "10.0.0.5", r); !errors.Is(err, ErrInvalidTarget) {
		t.Errorf("PinHost(address literal) = %v, want ErrInvalidTarget", err)
	}
}

func TestPinHostFailsClosedOnLookupError(t *testing.T) {
	s := mustScope(t, "10.0.0.5", "app.example.com")
	r := fakeResolver{err: errors.New("servfail")}
	if _, err := s.PinHost(context.Background(), "app.example.com", r); !errors.Is(err, ErrLookup) {
		t.Fatalf("PinHost on a failed lookup = %v, want ErrLookup", err)
	}
}

func TestPinHostRefusesAnEmptyAnswer(t *testing.T) {
	s := mustScope(t, "10.0.0.5", "app.example.com")
	r := fakeResolver{answers: map[string][]netip.Addr{}}
	if _, err := s.PinHost(context.Background(), "app.example.com", r); err == nil {
		t.Fatal("PinHost on an empty answer = nil error, want a refusal")
	}
}

func TestVerifyReportsResolutionDrift(t *testing.T) {
	s := mustScope(t, "10.0.0.5", "10.0.0.6", "app.example.com")
	ctx := context.Background()
	answers := map[string][]netip.Addr{"app.example.com": {addr("10.0.0.5")}}
	r := fakeResolver{answers: answers}

	pin, err := s.PinHost(ctx, "app.example.com", r)
	if err != nil {
		t.Fatalf("PinHost = %v", err)
	}
	if err := pin.Verify(ctx, r); err != nil {
		t.Fatalf("unchanged answer: Verify = %v, want nil", err)
	}
	for name, now := range map[string][]netip.Addr{
		"rebinds to loopback":          {addr("127.0.0.1")},
		"moves to an unpinned address": {addr("10.0.0.6")},
		"gains an unpinned address":    {addr("10.0.0.5"), addr("10.0.0.6")},
		"stops answering":              nil,
	} {
		answers["app.example.com"] = now
		if err := pin.Verify(ctx, r); !errors.Is(err, ErrDrift) {
			t.Errorf("%s: Verify = %v, want ErrDrift", name, err)
		}
	}
	answers["app.example.com"] = []netip.Addr{addr("::ffff:10.0.0.5")}
	if err := pin.Verify(ctx, r); err != nil {
		t.Errorf("IPv4-mapped form of a pinned address: Verify = %v, want nil", err)
	}
	if err := pin.Verify(ctx, fakeResolver{err: errors.New("servfail")}); !errors.Is(err, ErrLookup) {
		t.Errorf("Verify on a failed lookup = %v, want ErrLookup", err)
	}
}
