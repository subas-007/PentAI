package scope

import (
	"net/netip"
	"testing"
)

// Reserved is the single list of ranges no flow may reach. The egress gateway refuses the
// same ranges, so the two cannot disagree.
func TestReservedNamesTheRangesNoFlowMayReach(t *testing.T) {
	for _, reserved := range []string{
		"169.254.169.254/32", // cloud metadata
		"127.0.0.1/32",       // the host's loopback
		"224.0.0.1/32",       // multicast
		"fd00:ec2::254/128",  // AWS IPv6 metadata
		"0.0.0.0/0",          // overlaps everything reserved
	} {
		if !Reserved(netip.MustParsePrefix(reserved)) {
			t.Errorf("Reserved(%s) = false, want true", reserved)
		}
	}
	for _, open := range []string{"203.0.113.7/32", "10.20.30.0/24", "2001:db8::/32"} {
		if Reserved(netip.MustParsePrefix(open)) {
			t.Errorf("Reserved(%s) = true, want false", open)
		}
	}
}
