package sandbox

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"strings"

	"pentagi/backend/internal/scope"
)

// This file builds the egress rules a flow's gateway enforces. The gateway owns the flow's
// network namespace, which the tools share, so these rules bound every packet a tool sends.

var (
	// ErrEgressControlPlane means an allowance overlaps a network the backend is attached
	// to. The engine and the database sit on those networks, so no scope entry may reach them.
	ErrEgressControlPlane = errors.New("sandbox: egress allowance overlaps the control plane")
	// ErrBadAllowance means an allowance is not a usable prefix: it matches every address,
	// it is a reserved range, or it is written as an IPv4-mapped IPv6 address.
	ErrBadAllowance = errors.New("sandbox: egress allowance must be a specific, unreserved prefix")
	// ErrNoControlPlane means the backend is attached to no network, so there is nothing to deny.
	ErrNoControlPlane = errors.New("sandbox: the backend is attached to no network, so no control plane can be denied")
	// ErrBadGatewayImage means the gateway image is named by a tag, not a digest or content ID.
	ErrBadGatewayImage = errors.New("sandbox: egress gateway image must be pinned by digest or content ID")
	// ErrNoResolver means pinned names were given without a resolver to re-check them with.
	ErrNoResolver = errors.New("sandbox: pinned names need a resolver to re-check them")
)

// ControlPlane returns the networks the backend is attached to, from its interface
// addresses. Loopback is skipped, because it is not reachable from another namespace.
func ControlPlane(addrs []net.Addr) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, a := range addrs {
		n, ok := a.(*net.IPNet)
		if !ok || n.IP.IsLoopback() {
			continue
		}
		ip, ok := netip.AddrFromSlice(n.IP)
		ones, bits := n.Mask.Size()
		if !ok || bits == 0 || !netip.PrefixFrom(ip.Unmap(), ones).IsValid() {
			return nil, fmt.Errorf("sandbox: unreadable interface address %v", n)
		}
		out = append(out, netip.PrefixFrom(ip.Unmap(), ones).Masked())
	}
	if len(out) == 0 {
		return nil, ErrNoControlPlane
	}
	return out, nil
}

// checkAllowance returns p masked, or refuses it. A reserved range is refused even when a
// scope entry would allow it, because scope is checked first and this is the last check.
func checkAllowance(p netip.Prefix, controlPlane []netip.Prefix) (netip.Prefix, error) {
	if !p.IsValid() || p.Addr().Is4In6() || p.Bits() == 0 || scope.Reserved(p) {
		return netip.Prefix{}, ErrBadAllowance
	}
	p = p.Masked()
	for _, cp := range controlPlane {
		if p.Overlaps(cp) {
			return netip.Prefix{}, ErrEgressControlPlane
		}
	}
	return p, nil
}

// gatewayEnv renders the allow and deny lists the gateway loads when it starts.
func gatewayEnv(allow, deny []netip.Prefix) []string {
	return []string{"EGRESS_ALLOW=" + joinPrefixes(allow), "EGRESS_DENY=" + joinPrefixes(deny)}
}

func joinPrefixes(ps []netip.Prefix) string {
	parts := make([]string, len(ps))
	for i, p := range ps {
		parts[i] = p.String()
	}
	return strings.Join(parts, ",")
}

// Egress is one flow's network policy. The gateway image enforces it. The allowances and
// the addresses of the pinned names are reachable, and the control plane never is. Pins
// are checked again before every command, so a name that moves stops the flow.
type Egress struct {
	GatewayImage string
	Allow        []netip.Prefix
	ControlPlane []netip.Prefix
	Pins         []scope.Pinned
	Resolver     scope.Resolver
}

// allowances returns every prefix the flow may reach, each checked against the control
// plane and the reserved ranges.
func (e Egress) allowances(controlPlane []netip.Prefix) ([]netip.Prefix, error) {
	var out []netip.Prefix
	add := func(p netip.Prefix) error {
		checked, err := checkAllowance(p, controlPlane)
		if err != nil {
			return err
		}
		out = append(out, checked)
		return nil
	}
	for _, p := range e.Allow {
		if err := add(p); err != nil {
			return nil, err
		}
	}
	for _, pin := range e.Pins {
		for _, a := range pin.Addrs() {
			if err := add(netip.PrefixFrom(a, a.BitLen())); err != nil {
				return nil, err
			}
		}
	}
	return out, nil
}

// contentID is the form the engine reports an image's content in.
var contentID = regexp.MustCompile(`^sha256:[a-f0-9]{64}$`)

// checkGatewayImage accepts the gateway only by digest or by content ID. A tag can move,
// and a moving gateway could change the firewall without anyone reviewing it.
func checkGatewayImage(image string) error {
	if _, err := ParseImageRef(image); err == nil || contentID.MatchString(image) {
		return nil
	}
	return ErrBadGatewayImage
}
