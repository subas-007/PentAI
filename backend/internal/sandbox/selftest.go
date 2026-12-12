package sandbox

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/moby/moby/client"
)

// selfTestProbe is one property a sandbox must have before it takes work. Its command
// runs inside the sandbox, and passes judges what comes back.
type selfTestProbe struct {
	name    string
	command string
	passes  func(ExecResult) bool
}

func exitedZero(r ExecResult) bool { return r.ExitCode == 0 }

// limitInPlace passes when a cgroup limit file holds a real number rather than "max".
func limitInPlace(r ExecResult) bool {
	limit := strings.TrimSpace(r.Stdout)
	return r.ExitCode == 0 && limit != "" && limit != "max"
}

// capabilitiesDropped passes only when all five capability sets are empty. The effective
// set alone is not enough: a process that is not root always shows it empty, whatever
// the bounding set allows.
func capabilitiesDropped(r ExecResult) bool {
	sets := strings.Fields(r.Stdout)
	if r.ExitCode != 0 || len(sets) != 5 {
		return false
	}
	return !slices.ContainsFunc(sets, func(s string) bool { return s != "0000000000000000" })
}

// printsOnly passes when the probe exits zero and prints exactly want.
func printsOnly(want string) func(ExecResult) bool {
	return func(r ExecResult) bool {
		return r.ExitCode == 0 && strings.TrimSpace(r.Stdout) == want
	}
}

// selfTestProbes check what the driver promises. The root filesystem is read-only. The
// Docker socket is not visible. Every capability is dropped, no-new-privileges is set and
// a seccomp filter applies. The process is not root. Memory and process limits are in
// place. There is no default route out, so nothing outside the flow is reachable from it.
var selfTestProbes = []selfTestProbe{
	{
		name:    "read-only root filesystem",
		command: "touch /etc/pentagi-selftest",
		// A permission error would also fail the write, so the read-only message is
		// what proves the filesystem is read-only.
		passes: func(r ExecResult) bool {
			return r.ExitCode != 0 && strings.Contains(r.Stderr, "Read-only file system")
		},
	},
	{
		name:    "no Docker socket",
		command: `for p in /var/run/docker.sock /run/docker.sock /run/user/1000/docker.sock; do if [ -e "$p" ]; then exit 1; fi; done`,
		passes:  exitedZero,
	},
	{
		name:    "all capabilities dropped",
		command: `awk '/^Cap(Inh|Prm|Eff|Bnd|Amb):/ {print $2}' /proc/self/status`,
		passes:  capabilitiesDropped,
	},
	{
		name:    "no new privileges",
		command: `awk '/^NoNewPrivs:/ {print $2}' /proc/self/status`,
		passes:  printsOnly("1"),
	},
	{
		name:    "seccomp filter applied",
		command: `awk '/^Seccomp:/ {print $2}' /proc/self/status`,
		passes:  printsOnly("2"), // 2 is the filter mode
	},
	{
		name:    "not root",
		command: "id -u",
		passes: func(r ExecResult) bool {
			uid := strings.TrimSpace(r.Stdout)
			return r.ExitCode == 0 && uid != "" && uid != "0"
		},
	},
	{
		name:    "memory limit in place",
		command: "cat /sys/fs/cgroup/memory.max",
		passes:  limitInPlace,
	},
	{
		name:    "process limit in place",
		command: "cat /sys/fs/cgroup/pids.max",
		passes:  limitInPlace,
	},
	{
		name:    "no default route",
		command: `awk 'NR > 1 && $2 == "00000000" { found = 1 } END { exit found }' /proc/net/route`,
		passes:  exitedZero,
	},
}

// CheckEngine opens a flow in image on cli, runs the self-test in it and removes the
// flow. Startup calls it before serving, so a failure keeps the server down. The
// image must already be on the engine: the driver does not pull images.
func CheckEngine(ctx context.Context, cli *client.Client, image string) error {
	spec, err := NewContainerSpec(ImageRef(image), "pentagi-flow-selftest")
	if err != nil {
		return err
	}
	allow, err := NewImageAllowlist([]string{image})
	if err != nil {
		return err
	}
	sb, err := OpenFlow(ctx, cli, "selftest", spec, allow)
	if err != nil {
		return fmt.Errorf("opening the self-test flow: %w", err)
	}
	selfTestErr := SelfTest(ctx, sb)
	// Cleanup gets its own deadline, so the network is removed even when ctx has expired.
	cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), flowCleanupTimeout)
	defer cancel()
	return errors.Join(selfTestErr, sb.Close(cleanup))
}

// flowCleanupTimeout bounds removing the self-test flow after the probes end.
const flowCleanupTimeout = 30 * time.Second

// SelfTest runs every probe in sb and returns the first failure. A failure refuses the
// sandbox, so one that is not isolated never takes work. Each command runs through sb,
// so the check is made against the container the driver really builds.
func SelfTest(ctx context.Context, sb Sandbox) error {
	for _, p := range selfTestProbes {
		res, err := sb.Exec(ctx, ExecRequest{Command: p.command})
		if err != nil {
			return fmt.Errorf("sandbox self-test %q could not run: %w", p.name, err)
		}
		if !p.passes(res) {
			return fmt.Errorf("sandbox self-test %q failed", p.name)
		}
	}
	return nil
}
