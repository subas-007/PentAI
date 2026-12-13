package sandbox

import (
	"errors"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// This file decides what a tool container may be before any Docker call is made.
// The hardening is fixed by construction: ContainerSpec has no field that makes a
// container privileged, gives it root, mounts a host path, or shares the host's
// network. A caller can choose an image, a flow network and limits within fixed
// ceilings. It cannot turn the hardening off.

var (
	// ErrBadImage means the image is not pinned by a sha256 digest. A tag can be
	// moved to other content, so tags are refused.
	ErrBadImage = errors.New("sandbox: image must be pinned by sha256 digest, e.g. name@sha256:<64 hex>")
	// ErrBadNetwork means the network is not the flow network the driver creates.
	ErrBadNetwork = errors.New("sandbox: network must be a flow network named pentagi-flow-<id>")
	// ErrRootUser means the container would run as root, or in the root group.
	ErrRootUser = errors.New("sandbox: tools must run as a non-root uid and gid")
	// ErrBadLimit means a resource limit is zero, negative or above its ceiling.
	ErrBadLimit = errors.New("sandbox: resource limits must be positive and within their ceilings")
)

// digestRef accepts a sha256 digest, either as name@sha256:<hex> with an optional registry
// (with port) and a lowercase name, or as a bare content ID, sha256:<hex>. Both name one
// set of bytes. Anything else, including a tag, is refused. The regex is RE2, so it runs
// in linear time.
var digestRef = regexp.MustCompile(`^(?:([a-z0-9]+([._-][a-z0-9]+)*(:[0-9]+)?/)?[a-z0-9]+([._-][a-z0-9]+)*(/[a-z0-9]+([._-][a-z0-9]+)*)*@)?sha256:[a-f0-9]{64}$`)

// flowNetwork is the only network shape a tool may use. The driver creates each
// flow's network under this prefix and verifies it before use. The prefix keeps
// Compose networks such as pentagi_default out, and it keeps hex network IDs out.
var flowNetwork = regexp.MustCompile(`^pentagi-flow-[a-z0-9][a-z0-9_.-]{0,39}$`)

// userIDs accepts uid or uid:gid with no leading zeros and no zero ids. The range
// check that follows keeps each id within the 31-bit range that runtimes accept.
var userIDs = regexp.MustCompile(`^[1-9][0-9]*(:[1-9][0-9]*)?$`)

// Defaults for one tool container: the nobody user, 1 GiB of memory, two CPUs and
// 256 processes. A flow can ask for more, up to the ceilings below.
const (
	defaultUser        = "65534:65534"
	defaultMemoryBytes = 1 << 30
	defaultNanoCPUs    = 2e9
	defaultPidsLimit   = 256
)

// Ceilings for one tool container. They stop a flow from asking for a limit that
// would exhaust the host.
const (
	maxMemoryBytes = 8 << 30
	maxNanoCPUs    = 8e9
	maxPidsLimit   = 4096
)

// ImageRef is a container image pinned by digest. Validate checks it again, so a
// value that was not built by ParseImageRef is still refused.
type ImageRef string

// ParseImageRef accepts an image only when it is pinned by sha256 digest.
func ParseImageRef(s string) (ImageRef, error) {
	if !digestRef.MatchString(s) {
		return "", ErrBadImage
	}
	return ImageRef(s), nil
}

// ImageAllowlist is the set of images tools may run. Matching is exact. The driver
// checks it when a flow opens.
type ImageAllowlist struct {
	refs []ImageRef
}

// NewImageAllowlist parses every entry, so a bad entry fails at startup.
func NewImageAllowlist(refs []string) (ImageAllowlist, error) {
	var out ImageAllowlist
	for _, r := range refs {
		ref, err := ParseImageRef(r)
		if err != nil {
			return ImageAllowlist{}, err
		}
		out.refs = append(out.refs, ref)
	}
	return out, nil
}

// Allows reports whether ref is on the list. An empty list allows nothing.
func (a ImageAllowlist) Allows(ref ImageRef) bool {
	return slices.Contains(a.refs, ref)
}

// ContainerSpec is the caller's view of one tool container. The security settings
// (read-only root filesystem, no capabilities, no-new-privileges, not privileged,
// no mounts) are applied by the driver and are not fields here.
type ContainerSpec struct {
	Image       ImageRef
	Network     string
	User        string
	MemoryBytes int64
	NanoCPUs    int64
	PidsLimit   int64
}

// NewContainerSpec returns the default spec for image on network. On error it
// returns an empty spec, so a caller cannot use a half-built one by mistake.
func NewContainerSpec(image ImageRef, network string) (ContainerSpec, error) {
	spec := ContainerSpec{
		Image:       image,
		Network:     network,
		User:        defaultUser,
		MemoryBytes: defaultMemoryBytes,
		NanoCPUs:    defaultNanoCPUs,
		PidsLimit:   defaultPidsLimit,
	}
	if err := spec.Validate(); err != nil {
		return ContainerSpec{}, err
	}
	return spec, nil
}

// Validate refuses a spec that would run an unpinned image, on a network other than
// a flow network, as root or in the root group, or with a limit outside its range.
func (c ContainerSpec) Validate() error {
	if _, err := ParseImageRef(string(c.Image)); err != nil {
		return err
	}
	if !flowNetwork.MatchString(c.Network) {
		return ErrBadNetwork
	}
	if !validUser(c.User) {
		return ErrRootUser
	}
	if c.MemoryBytes <= 0 || c.MemoryBytes > maxMemoryBytes ||
		c.NanoCPUs <= 0 || c.NanoCPUs > maxNanoCPUs ||
		c.PidsLimit <= 0 || c.PidsLimit > maxPidsLimit {
		return ErrBadLimit
	}
	return nil
}

// validUser checks the shape with the regex, then checks each id against the
// 31-bit range that runtimes accept.
func validUser(user string) bool {
	if !userIDs.MatchString(user) {
		return false
	}
	for _, id := range strings.Split(user, ":") {
		if _, err := strconv.ParseUint(id, 10, 31); err != nil {
			return false
		}
	}
	return true
}
