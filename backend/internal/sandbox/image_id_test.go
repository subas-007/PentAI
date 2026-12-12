package sandbox

import (
	"errors"
	"strings"
	"testing"
)

// A content ID is the engine's sha256 of an image. It names one set of bytes, as a
// digest does, so a locally built image can be pinned without a registry.
func TestParseImageRefAcceptsAContentIDAsADigest(t *testing.T) {
	id := "sha256:" + strings.Repeat("c", 64)
	ref, err := ParseImageRef(id)
	if err != nil {
		t.Fatalf("ParseImageRef(content ID) = %v, want it accepted", err)
	}
	if string(ref) != id {
		t.Fatalf("ParseImageRef(content ID) = %q, want the same ID", ref)
	}
}

func TestParseImageRefStillRefusesTagsAndShortIDs(t *testing.T) {
	for _, bad := range []string{"nmap:latest", "sha256:abc", "sha256:" + strings.Repeat("G", 64)} {
		if _, err := ParseImageRef(bad); !errors.Is(err, ErrBadImage) {
			t.Errorf("ParseImageRef(%q) = %v, want ErrBadImage", bad, err)
		}
	}
}
