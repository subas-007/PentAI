package sandbox

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/client"
)

var (
	// ErrListenerReachable means a tool reached a listener on the flow network that no scope
	// entry allows, so the gateway's rules are not refusing what they must.
	ErrListenerReachable = errors.New("sandbox: a tool reached a listener the flow was not allowed to reach")
	// ErrListenerDown means the self-test's listener never answered an unfiltered connection.
	// A refusal from a tool would then prove nothing, so the self-test fails.
	ErrListenerDown = errors.New("sandbox: the self-test listener never answered an unfiltered connection")
	// ErrEngineAPIReachable means a container on a flow network reached the engine's API on
	// its bridge address. The engine's firewall should drop that input.
	ErrEngineAPIReachable = errors.New("sandbox: the engine's API answered on a flow bridge address")
	// ErrSharedNamespace means a tool does not share the gateway's network namespace, so the
	// gateway's rules would not bound its traffic.
	ErrSharedNamespace = errors.New("sandbox: tools do not share the egress gateway's network namespace")
	// ErrProbeUnavailable means a tool the check needs is missing from the image, so the check
	// cannot run. It is a failure, never a pass.
	ErrProbeUnavailable = errors.New("sandbox: a tool the self-test needs is missing from the image")
)

// toolAttempts is how many times a tool tries a refused listener. The self-test's listener
// restarts after each connection, and a connection in that gap is refused whether or not
// the gateway is open. Several attempts make a missed open gateway very unlikely.
const toolAttempts = 3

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

// gatewayLookup sets gw to the address of the default route, which is the flow bridge's own
// address. It exits 2 when that address cannot be found or nc is missing, so a probe that
// cannot run is a failure, never a pass.
const gatewayLookup = `command -v nc >/dev/null 2>&1 || exit 2; gw=$(ip route show default | awk '{print $3; exit}'); [ -n "$gw" ] || exit 2; `

// listenerScript serves on the self-test port, one connection at a time, until its container
// is removed.
const listenerScript = `while true; do echo ok | nc -l -p 8080; done`

// connectTo makes one connection attempt. It exits 0 when the connection is made, 1 when it
// is refused or times out, and 2 when nc is missing, so a missing tool is never read as a
// refusal.
func connectTo(addr, port string) string {
	return "command -v nc >/dev/null 2>&1 || exit 2; nc -w 3 " + addr + " " + port + " </dev/null >/dev/null 2>&1"
}

// connectCommand makes one connection attempt to the self-test listener.
func connectCommand(addr string) string {
	return connectTo(addr, "8080")
}

// selfTestProbes check what the driver promises. The root filesystem is read-only. The
// Docker socket is not visible. Every capability is dropped, no-new-privileges is set and
// a seccomp filter applies. The process is not root. Memory and process limits are in
// place. The engine's API is refused on the flow bridge address. The listener checks, in
// CheckEngine, prove the gateway refuses a reachable address.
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
		// The engine answers its API on the flow bridge's address. The gateway denies that
		// address too, so this probe passes even without the engine's own firewall rule. The
		// engine rule is checked by engineAPIUnreachable, from a container the gateway does not
		// filter. Exit 2 means the probe could not run, which is a failure.
		name:    "control plane unreachable",
		command: gatewayLookup + `if nc -w 3 "$gw" 2376 </dev/null >/dev/null 2>&1; then exit 1; fi`,
		passes:  exitedZero,
	},
}

// CheckEngine opens a flow in image on cli, runs the self-test in it and removes the flow.
// Startup calls it before serving, so a failure keeps the server down. The image must
// already be on the engine: the driver does not pull images. The flow has no allowances, so
// the self-test runs with everything refused except what the flow's own checks need.
func CheckEngine(ctx context.Context, cli *client.Client, image string, egress Egress) error {
	spec, err := NewContainerSpec(ImageRef(image), "pentagi-flow-selftest")
	if err != nil {
		return err
	}
	allow, err := NewImageAllowlist([]string{image})
	if err != nil {
		return err
	}
	sb, err := OpenFlow(ctx, cli, "selftest", spec, allow, egress)
	if err != nil {
		return fmt.Errorf("opening the self-test flow: %w", err)
	}
	selfTestErr := SelfTest(ctx, sb)
	if selfTestErr == nil {
		selfTestErr = sb.refusesListener(ctx, image)
	}
	if selfTestErr == nil {
		selfTestErr = sb.engineAPIUnreachable(ctx, image)
	}
	// Cleanup gets its own deadline, so the flow is removed even when ctx has expired.
	cleanup, cancel := cleanupContext(ctx)
	defer cancel()
	return errors.Join(selfTestErr, sb.Close(cleanup))
}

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

// refusesListener proves the gateway refuses a reachable address, which the probes alone
// cannot. A listener starts on the flow network, and it is not allowed. An unfiltered
// container on the same network must reach it first, so the listener is up. Then the tools
// must not, on every attempt. Before that, the tool must share the gateway's namespace, or
// the refusal would come from somewhere else.
func (d *DockerSandbox) refusesListener(ctx context.Context, image string) (err error) {
	lab, err := d.unfilteredContainer(ctx, image, listenerScript)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, d.remove(lab)) }()

	addr, err := d.containerAddress(ctx, lab)
	if err != nil {
		return err
	}
	if err := d.waitForListener(ctx, image, addr); err != nil {
		return err
	}
	if err := d.checkSharedNamespace(ctx); err != nil {
		return err
	}
	for range toolAttempts {
		res, err := d.Exec(ctx, ExecRequest{Command: connectCommand(addr)})
		if err != nil {
			return err
		}
		switch res.ExitCode {
		case 0:
			return ErrListenerReachable
		case 2:
			return ErrProbeUnavailable
		}
	}
	return nil
}

// checkSharedNamespace runs a tool that prints its own addresses, and requires the gateway's
// address to be among them. A tool on any other network would not share the gateway's rules.
func (d *DockerSandbox) checkSharedNamespace(ctx context.Context) error {
	gw, err := d.containerAddress(ctx, d.gatewayID)
	if err != nil {
		return err
	}
	res, err := d.Exec(ctx, ExecRequest{Command: "ip -4 addr show | grep -q 'inet " + gw + "/'"})
	if err != nil {
		return err
	}
	if res.ExitCode != 0 {
		return ErrSharedNamespace
	}
	return nil
}

// waitForListener retries an unfiltered connection until the listener answers, since it may
// still be starting. It fails if the listener never answers, or if nc is missing.
func (d *DockerSandbox) waitForListener(ctx context.Context, image, addr string) error {
	for range 20 {
		code, err := d.unfilteredRun(ctx, image, connectCommand(addr))
		if err != nil {
			return err
		}
		switch code {
		case 0:
			return nil
		case 2:
			return ErrProbeUnavailable
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(250 * time.Millisecond):
		}
	}
	return ErrListenerDown
}

// engineAPIUnreachable checks, from a container the gateway does not filter, that the
// engine's API does not answer on the flow bridge address. The engine's firewall drops that
// input, so the connection must fail. A connection that succeeds means the rule is missing.
func (d *DockerSandbox) engineAPIUnreachable(ctx context.Context, image string) error {
	bridge, err := d.bridgeGateways(ctx)
	if err != nil {
		return err
	}
	code, err := d.unfilteredRun(ctx, image, connectTo(bridge[0].Addr().String(), "2376"))
	if err != nil {
		return err
	}
	switch code {
	case 0:
		return ErrEngineAPIReachable
	case 2:
		return ErrProbeUnavailable
	}
	return nil
}

// unfilteredContainer starts a hardened container on the flow network, with no gateway in
// the way. It is used only for the self-test's own listener and control connections. The
// container is removed if it cannot start, or if the runtime ignores one of its settings.
func (d *DockerSandbox) unfilteredContainer(ctx context.Context, image, script string) (string, error) {
	hc := d.hostConfig()
	hc.NetworkMode = container.NetworkMode(d.networkID)
	created, err := d.cli.ContainerCreate(ctx, client.ContainerCreateOptions{
		Config: &container.Config{
			Image:      image,
			User:       d.spec.User,
			Entrypoint: []string{"sh", "-c"},
			Cmd:        []string{script},
			Labels:     map[string]string{flowLabel: d.flowID},
		},
		HostConfig: hc,
	})
	if err != nil {
		return "", fmt.Errorf("sandbox: create self-test container: %w", err)
	}
	if len(created.Warnings) > 0 {
		return "", errors.Join(ErrSettingsIgnored, d.remove(created.ID))
	}
	if _, err := d.cli.ContainerStart(ctx, created.ID, client.ContainerStartOptions{}); err != nil {
		return "", errors.Join(fmt.Errorf("sandbox: start self-test container: %w", err), d.remove(created.ID))
	}
	return created.ID, nil
}

// unfilteredRun runs command in an unfiltered container and returns its exit status.
func (d *DockerSandbox) unfilteredRun(ctx context.Context, image, command string) (code int, err error) {
	id, err := d.unfilteredContainer(ctx, image, command)
	if err != nil {
		return -1, err
	}
	defer func() { err = errors.Join(err, d.remove(id)) }()
	return d.exitCode(ctx, id)
}

// containerAddress returns the address a container has on the flow network.
func (d *DockerSandbox) containerAddress(ctx context.Context, id string) (string, error) {
	res, err := d.cli.ContainerInspect(ctx, id, client.ContainerInspectOptions{})
	if err != nil {
		return "", fmt.Errorf("sandbox: inspect self-test container: %w", err)
	}
	ep, ok := res.Container.NetworkSettings.Networks[d.spec.Network]
	if !ok || !ep.IPAddress.IsValid() {
		return "", fmt.Errorf("sandbox: container has no address on %s", d.spec.Network)
	}
	return ep.IPAddress.String(), nil
}
