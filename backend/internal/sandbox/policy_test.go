package sandbox

import (
	"errors"
	"math"
	"strings"
	"testing"
)

const goodDigest = "@sha256:" + "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

func goodImage() ImageRef { return ImageRef("docker.io/instrumentisto/nmap" + goodDigest) }

// validSpec is a spec that passes Validate. Each test changes only the field it is about.
func validSpec() ContainerSpec {
	return ContainerSpec{
		Image:       goodImage(),
		Network:     "pentagi-flow-7",
		User:        "1000:1000",
		MemoryBytes: 1 << 30,
		NanoCPUs:    2e9,
		PidsLimit:   256,
	}
}

func mustAllowlist(t *testing.T, refs ...ImageRef) ImageAllowlist {
	t.Helper()
	strs := make([]string, 0, len(refs))
	for _, r := range refs {
		strs = append(strs, string(r))
	}
	list, err := NewImageAllowlist(strs)
	if err != nil {
		t.Fatal(err)
	}
	return list
}

func TestAllowlistAllowsOnlyListedImages(t *testing.T) {
	list := mustAllowlist(t, goodImage())
	if !list.Allows(goodImage()) {
		t.Error("listed image refused")
	}
	if list.Allows(ImageRef("docker.io/instrumentisto/nmap@sha256:" + strings.Repeat("b", 64))) {
		t.Error("unlisted digest allowed")
	}
	if _, err := NewImageAllowlist([]string{"nmap:latest"}); !errors.Is(err, ErrBadImage) {
		t.Errorf("allowlist with a tag = %v, want ErrBadImage", err)
	}
	if (ImageAllowlist{}).Allows(goodImage()) {
		t.Error("empty allowlist allowed an image")
	}
}

func TestParseImageRefRequiresADigest(t *testing.T) {
	if _, err := ParseImageRef("docker.io/instrumentisto/nmap" + goodDigest); err != nil {
		t.Fatalf("pinned image refused: %v", err)
	}
	if _, err := ParseImageRef("localhost:5000/lab/target" + goodDigest); err != nil {
		t.Fatalf("pinned image with a registry port refused: %v", err)
	}
	for _, bad := range []string{
		"instrumentisto/nmap:latest",
		"instrumentisto/nmap",
		"instrumentisto/nmap@sha256:abc",
		"instrumentisto/nmap@sha256:" + strings.Repeat("A", 64),
		"instrumentisto/nmap@sha256:" + strings.Repeat("g", 64),
		"instrumentisto/nmap@sha512:" + strings.Repeat("a", 128),
		"Instrumentisto/nmap" + goodDigest,
		"instrumentisto/nmap;id" + goodDigest,
		"instrumentisto/nmap $(id)" + goodDigest,
		"",
	} {
		if _, err := ParseImageRef(bad); !errors.Is(err, ErrBadImage) {
			t.Errorf("ParseImageRef(%q) = %v, want ErrBadImage", bad, err)
		}
	}
}

func TestNewContainerSpecIsHardenedByDefault(t *testing.T) {
	spec, err := NewContainerSpec(goodImage(), "pentagi-flow-7")
	if err != nil {
		t.Fatalf("NewContainerSpec = %v", err)
	}
	if spec.User != "65534:65534" || spec.MemoryBytes != 1<<30 || spec.NanoCPUs != 2e9 || spec.PidsLimit != 256 {
		t.Fatalf("defaults = %+v", spec)
	}
}

func TestNewContainerSpecReturnsNoSpecOnError(t *testing.T) {
	if spec, err := NewContainerSpec("nmap:latest", "pentagi-flow-1"); !errors.Is(err, ErrBadImage) || spec != (ContainerSpec{}) {
		t.Errorf("unpinned image: spec = %+v, err = %v; want an empty spec and ErrBadImage", spec, err)
	}
	if spec, err := NewContainerSpec(goodImage(), "host"); !errors.Is(err, ErrBadNetwork) || spec != (ContainerSpec{}) {
		t.Errorf("host network: spec = %+v, err = %v; want an empty spec and ErrBadNetwork", spec, err)
	}
}

func TestContainerSpecRefusesNetworksOutsideTheFlowPrefix(t *testing.T) {
	for _, network := range []string{
		"pentagi_default", // the Compose network that holds the database
		"bridge", "host", "none", "default", "ingress", "",
		"pentagi-flow-", "Pentagi-flow-7", "container:pentagi-flow-7", "pentagi-flow-7 x",
		"pentagi-flow-" + strings.Repeat("a", 41),
		"a1b2c3d4e5f6", // a hex network ID or ID prefix
	} {
		spec := validSpec()
		spec.Network = network
		if err := spec.Validate(); !errors.Is(err, ErrBadNetwork) {
			t.Errorf("network %q: Validate = %v, want ErrBadNetwork", network, err)
		}
	}
	for _, network := range []string{"pentagi-flow-7", "pentagi-flow-run_1.2"} {
		spec := validSpec()
		spec.Network = network
		if err := spec.Validate(); err != nil {
			t.Errorf("flow network %q refused: %v", network, err)
		}
	}
}

func TestContainerSpecRefusesRootUsersAndGroups(t *testing.T) {
	for _, user := range []string{
		"", "0", "0:0", "1000:0", "0:1000", "root", "-1", "00", "01000",
		" 1000", "1000:", ":1000", "2147483648", "1000:2147483648",
	} {
		spec := validSpec()
		spec.User = user
		if err := spec.Validate(); !errors.Is(err, ErrRootUser) {
			t.Errorf("user %q: Validate = %v, want ErrRootUser", user, err)
		}
	}
}

func TestContainerSpecAcceptsNonRootUsers(t *testing.T) {
	for _, user := range []string{"1000", "1000:1000", "65534:65534", "2147483647"} {
		spec := validSpec()
		spec.User = user
		if err := spec.Validate(); err != nil {
			t.Errorf("user %q refused: %v", user, err)
		}
	}
}

func TestContainerSpecRefusesLimitsOutsideTheCeilings(t *testing.T) {
	for name, mutate := range map[string]func(*ContainerSpec){
		"memory zero":     func(c *ContainerSpec) { c.MemoryBytes = 0 },
		"memory negative": func(c *ContainerSpec) { c.MemoryBytes = -1 },
		"memory too big":  func(c *ContainerSpec) { c.MemoryBytes = math.MaxInt64 },
		"cpus zero":       func(c *ContainerSpec) { c.NanoCPUs = 0 },
		"cpus too many":   func(c *ContainerSpec) { c.NanoCPUs = math.MaxInt64 },
		"pids zero":       func(c *ContainerSpec) { c.PidsLimit = 0 },
		"pids too many":   func(c *ContainerSpec) { c.PidsLimit = math.MaxInt64 },
	} {
		spec := validSpec()
		mutate(&spec)
		if err := spec.Validate(); !errors.Is(err, ErrBadLimit) {
			t.Errorf("%s: Validate = %v, want ErrBadLimit", name, err)
		}
	}
}

func TestContainerSpecRefusesAnUnpinnedImage(t *testing.T) {
	spec := validSpec()
	spec.Image = "nmap:latest"
	if err := spec.Validate(); !errors.Is(err, ErrBadImage) {
		t.Errorf("Validate = %v, want ErrBadImage", err)
	}
}
