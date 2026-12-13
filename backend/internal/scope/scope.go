// Package scope decides whether a target is inside a flow's authorized scope.
// It is defence in depth. The authoritative boundary is the sandbox's egress
// allowlist (spec §12), because a shell can reach a host that a check on the
// command text missed. Targets here are single host tokens, never command lines.
package scope

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
)

var (
	// ErrInvalidTarget means the token is not a plain host name or IP address.
	ErrInvalidTarget = errors.New("scope: target is not a plain host name or IP address")
	// ErrOutOfScope means the target is not inside the authorized scope.
	ErrOutOfScope = errors.New("scope: target is outside the authorized scope")
	// ErrDrift means a name now resolves to an address it did not resolve to when pinned.
	ErrDrift = errors.New("scope: name resolves to addresses other than those pinned")
	// ErrLookup means a name could not be resolved. The detail is left out on
	// purpose: a resolver's own address can appear in a lookup error.
	ErrLookup = errors.New("scope: name lookup failed")
)

// alwaysDenied covers the host itself (loopback, unspecified), link-local and
// cloud metadata addresses, reserved and multicast space, and the translation
// and compatibility prefixes that can embed those addresses. No scope entry may
// overlap these, so a wide block such as 0.0.0.0/0 is refused rather than narrowed.
var alwaysDenied = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("100.100.100.200/32"), // Alibaba Cloud metadata
	netip.MustParsePrefix("240.0.0.0/4"),        // reserved, includes broadcast
	netip.MustParsePrefix("224.0.0.0/4"),
	netip.MustParsePrefix("::/96"), // IPv4-compatible, includes ::
	netip.MustParsePrefix("::1/128"),
	netip.MustParsePrefix("64:ff9b::/96"), // NAT64 can embed metadata addresses
	netip.MustParsePrefix("fe80::/10"),
	netip.MustParsePrefix("fd00:ec2::254/128"), // AWS IPv6 metadata
	netip.MustParsePrefix("ff00::/8"),
}

// Reserved reports whether p overlaps a range no flow may reach, such as the host's
// loopback or cloud metadata. A prefix that matches everything is reserved too.
func Reserved(p netip.Prefix) bool {
	for _, d := range alwaysDenied {
		if p.Overlaps(d) {
			return true
		}
	}
	return false
}

// Scope is the set of targets one flow may touch.
type Scope struct {
	prefixes []netip.Prefix // single addresses (as /32 or /128) and CIDR blocks
	hosts    []string       // exact host names
	suffixes []string       // "*.example.com" is stored as ".example.com"
}

// Parse builds a scope from entries. Each entry is an IP address, a CIDR block,
// a host name, or "*.domain", which covers subdomains of domain but not the
// domain itself. An entry that would overlap an always-denied range is refused.
func Parse(entries []string) (Scope, error) {
	var s Scope
	for _, raw := range entries {
		entry := strings.TrimSpace(raw)
		if a, err := netip.ParseAddr(entry); err == nil {
			if err := s.addPrefix(netip.PrefixFrom(a, a.BitLen()), entry); err != nil {
				return Scope{}, err
			}
			continue
		}
		if p, err := netip.ParsePrefix(entry); err == nil {
			if err := s.addPrefix(p.Masked(), entry); err != nil {
				return Scope{}, err
			}
			continue
		}
		if domain, wildcard := strings.CutPrefix(entry, "*."); wildcard {
			name, err := normalizeHost(domain)
			if err != nil {
				return Scope{}, fmt.Errorf("scope: %q: %w", entry, err)
			}
			if err := refuseLoopbackName(entry, name); err != nil {
				return Scope{}, err
			}
			s.suffixes = append(s.suffixes, "."+name)
			continue
		}
		name, err := normalizeHost(entry)
		if err != nil {
			return Scope{}, fmt.Errorf("scope: %q: %w", entry, err)
		}
		if err := refuseLoopbackName(entry, name); err != nil {
			return Scope{}, err
		}
		s.hosts = append(s.hosts, name)
	}
	return s, nil
}

// refuseLoopbackName rejects localhost names. RFC 6761 makes them resolve to
// loopback whatever the resolver says, so they can never be in scope.
func refuseLoopbackName(entry, name string) error {
	if name == "localhost" || strings.HasSuffix(name, ".localhost") {
		return fmt.Errorf("scope: %q always resolves to loopback, which is never in scope", entry)
	}
	return nil
}

func (s *Scope) addPrefix(p netip.Prefix, entry string) error {
	switch {
	case p.Addr().Zone() != "":
		return fmt.Errorf("scope: %q: zones are not allowed in scope entries", entry)
	case p.Addr().Is4In6():
		return fmt.Errorf("scope: %q: write IPv4 entries in IPv4 form", entry)
	}
	for _, denied := range alwaysDenied {
		if p.Overlaps(denied) {
			return fmt.Errorf("scope: %q reaches the host itself, a link-local or a multicast range, which is never in scope", entry)
		}
	}
	s.prefixes = append(s.prefixes, p)
	return nil
}

// Contains returns nil when target is inside the scope. Anything that is not a
// plain host name or IP address is ErrInvalidTarget; anything else outside the
// scope is ErrOutOfScope. A name is judged by its spelling alone, so a nil
// result for a name does not show where it points. Call PinHost before any
// traffic reaches a name.
func (s Scope) Contains(target string) error {
	if a, err := netip.ParseAddr(target); err == nil {
		if a.Zone() != "" {
			return ErrInvalidTarget
		}
		if s.containsAddr(a) {
			return nil
		}
		return ErrOutOfScope
	}
	name, err := normalizeHost(target)
	if err != nil {
		return err
	}
	if s.containsName(name) {
		return nil
	}
	return ErrOutOfScope
}

func (s Scope) containsAddr(a netip.Addr) bool {
	a = a.Unmap()
	return slices.ContainsFunc(s.prefixes, func(p netip.Prefix) bool { return p.Contains(a) })
}

func (s Scope) containsName(name string) bool {
	if slices.Contains(s.hosts, name) {
		return true
	}
	return slices.ContainsFunc(s.suffixes, func(suffix string) bool {
		return strings.HasSuffix(name, suffix)
	})
}

// normalizeHost lower-cases a host name, drops one trailing dot, and refuses
// anything a resolver or a tool could read as an address in disguise.
func normalizeHost(raw string) (string, error) {
	// Refuse non-ASCII before lower-casing: strings.ToLower folds some non-ASCII
	// letters, such as the Kelvin sign, onto ASCII ones.
	for i := range len(raw) {
		if raw[i] >= 0x80 {
			return "", ErrInvalidTarget
		}
	}
	name := strings.ToLower(strings.TrimSuffix(raw, "."))
	if name == "" || len(name) > 253 {
		return "", ErrInvalidTarget
	}
	labels := strings.Split(name, ".")
	for _, label := range labels {
		if !validLabel(label) {
			return "", ErrInvalidTarget
		}
	}
	// inet_aton-style parsers read names such as 2130706433, 0x7f.1 or 010.0.0.5
	// as addresses. A purely numeric or 0x-prefixed last label is the tell.
	last := labels[len(labels)-1]
	if strings.HasPrefix(last, "0x") || strings.Trim(last, "0123456789") == "" {
		return "", ErrInvalidTarget
	}
	return name, nil
}

func validLabel(label string) bool {
	if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
		return false
	}
	for i := range len(label) {
		c := label[i]
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
			return false
		}
	}
	return true
}

// Resolver looks up the addresses of a host name. net.DefaultResolver satisfies it.
type Resolver interface {
	LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error)
}

var _ Resolver = (*net.Resolver)(nil)

// Pinned is the address set a name resolved to when the scope was checked.
type Pinned struct {
	name  string
	addrs []netip.Addr
}

// PinHost resolves a host name that is in scope. Every address it returns must
// sit inside an IP or CIDR entry, because the egress allowlist works on
// addresses. Any lookup failure fails closed. Give the tool these addresses, not
// the name, because a second lookup by the tool may answer differently.
func (s Scope) PinHost(ctx context.Context, host string, r Resolver) (Pinned, error) {
	name, err := normalizeHost(host)
	if err != nil {
		return Pinned{}, err
	}
	if !s.containsName(name) {
		return Pinned{}, ErrOutOfScope
	}
	answers, err := r.LookupNetIP(ctx, "ip", name)
	if err != nil {
		return Pinned{}, ErrLookup
	}
	if len(answers) == 0 {
		return Pinned{}, fmt.Errorf("scope: %s resolves to no addresses", name)
	}
	addrs := make([]netip.Addr, 0, len(answers))
	for _, a := range answers {
		if !s.containsAddr(a) {
			return Pinned{}, ErrOutOfScope
		}
		addrs = append(addrs, a.Unmap())
	}
	return Pinned{name: name, addrs: addrs}, nil
}

// Addrs returns the addresses the name resolved to when it was pinned.
func (p Pinned) Addrs() []netip.Addr {
	return slices.Clone(p.addrs)
}

// Verify re-resolves the pinned name. Every address it now returns must have
// been pinned, or the answer has drifted, as in DNS rebinding.
func (p Pinned) Verify(ctx context.Context, r Resolver) error {
	answers, err := r.LookupNetIP(ctx, "ip", p.name)
	if err != nil {
		return ErrLookup
	}
	if len(answers) == 0 {
		return ErrDrift
	}
	for _, a := range answers {
		if !slices.Contains(p.addrs, a.Unmap()) {
			return ErrDrift
		}
	}
	return nil
}
