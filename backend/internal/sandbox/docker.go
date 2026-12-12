package sandbox

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/moby/moby/api/pkg/stdcopy"
	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/api/types/mount"
	"github.com/moby/moby/client"

	"pentagi/backend/internal/scope"
)

// This file runs tool commands in Docker containers. Each flow has a network and an egress
// gateway. The gateway holds the flow's network namespace, and the tools share it, so every
// packet a tool sends passes the gateway's firewall (egress.go). Each container is built
// from a ContainerSpec that the caller cannot weaken. The Docker client is the only path to
// the daemon, and it is given an endpoint from the caller. Nothing here mounts a host path or
// the Docker socket.

var (
	// ErrImageNotAllowed means the image is pinned but not on the allowlist.
	ErrImageNotAllowed = errors.New("sandbox: image is not on the allowlist")
	// ErrNetworkMismatch means the flow network is not the one this driver created.
	ErrNetworkMismatch = errors.New("sandbox: flow network is not the one this driver created")
	// ErrGatewayMismatch means the egress gateway is not the one this driver started.
	ErrGatewayMismatch = errors.New("sandbox: egress gateway is not the one this driver started")
	// ErrGatewayNotReady means the gateway has not loaded its rules, or has stopped. No
	// tool runs through a gateway in that state. The error text says why.
	ErrGatewayNotReady = errors.New("sandbox: egress gateway has not loaded its rules")
	// ErrGatewayNoHealthcheck means the gateway's image has no health check, so the driver
	// cannot tell when its rules are loaded.
	ErrGatewayNoHealthcheck = errors.New("sandbox: egress gateway image has no health check")
	// ErrNoBridgeGateway means the flow network reports no gateway address. The engine
	// answers on that address, so the driver refuses to run without knowing it.
	ErrNoBridgeGateway = errors.New("sandbox: flow network has no gateway address to refuse")
	// ErrAllowRefused means the gateway rejected an allowance while the flow was running.
	ErrAllowRefused = errors.New("sandbox: egress gateway refused the allowance")
	// ErrDrift means a pinned name no longer resolves to the addresses it had when the scope
	// was checked. It is the scope package's error, so callers test one value.
	ErrDrift = scope.ErrDrift
	// ErrRuntimeNotHardened means the daemon cannot give the isolation the driver relies
	// on: an engine older than 28, or one without seccomp.
	ErrRuntimeNotHardened = errors.New("sandbox: Docker Engine 28 or newer with seccomp is required")
	// ErrSettingsIgnored means the runtime reported that it ignored a setting, so the
	// container was removed rather than run without that setting.
	ErrSettingsIgnored = errors.New("sandbox: the runtime ignored a hardening or limit setting")
	// ErrTimeout means the command outlived its timeout. Its container is removed, which
	// stops it, and the output it produced before then is returned with the error.
	ErrTimeout = errors.New("sandbox: command timed out and its container was removed")
)

const (
	// flowLabel marks the flow network and the containers on it, so the driver can
	// recognise its own.
	flowLabel = "pentagi.flow"
	// defaultTimeout applies when a request sets no timeout (spec §16).
	defaultTimeout = 1200 * time.Second
	// removeTimeout bounds the removal call, which runs after the command's context
	// has ended.
	removeTimeout = 10 * time.Second
	// cleanupTimeout bounds the cleanup of a flow, which can run after its context ended.
	cleanupTimeout = 30 * time.Second
	// gatewayMemory and gatewayPids bound the gateway, which only holds rules.
	gatewayMemory = 64 << 20
	gatewayPids   = 64
	// gatewayReadyTimeout bounds the wait for the gateway's rules. The gateway's health check
	// runs once a second, so the rules are normally in place within a few seconds.
	gatewayReadyTimeout = 60 * time.Second
	gatewayPollInterval = 200 * time.Millisecond
)

// jsonLogCap caps the daemon's container logs. Without a cap, a noisy tool fills the host
// disk, and every other service with it.
var jsonLogCap = container.LogConfig{
	Type:   "json-file",
	Config: map[string]string{"max-size": "1m", "max-file": "1"},
}

// DockerSandbox runs one flow's commands in hardened containers that share the flow's
// gateway namespace. It implements Sandbox. File operations are not available yet.
type DockerSandbox struct {
	cli          *client.Client
	spec         ContainerSpec
	flowID       string
	networkID    string
	gatewayID    string
	volumeName   string
	volumeOwned  bool
	controlPlane []netip.Prefix
	pins         []scope.Pinned
	resolver     scope.Resolver
}

var _ Sandbox = (*DockerSandbox)(nil)

// NewEngineClient connects to the tool engine over mutual TLS. certDir holds the CA and
// the client certificate and key the engine issued. Config accepts only tcp:// hosts, so
// the host's Docker socket is never reached through this client.
func NewEngineClient(host, certDir string) (*client.Client, error) {
	return client.New(
		client.WithHost(host),
		client.WithTLSClientConfig(
			filepath.Join(certDir, "ca.pem"),
			filepath.Join(certDir, "cert.pem"),
			filepath.Join(certDir, "key.pem"),
		),
	)
}

// OpenFlow checks that the daemon can run a flow, creates the flow's network and its egress
// gateway, and returns a sandbox bound to them. The network name is derived from the flow
// ID, so a caller cannot point the driver at a network it did not create. A flow that fails
// to open leaves nothing behind.
func OpenFlow(ctx context.Context, cli *client.Client, flowID string, spec ContainerSpec, allow ImageAllowlist, egress Egress) (*DockerSandbox, error) {
	name := "pentagi-flow-" + flowID
	spec.Network = name
	if err := spec.Validate(); err != nil {
		return nil, err
	}
	if !allow.Allows(spec.Image) {
		return nil, ErrImageNotAllowed
	}
	if err := checkGatewayImage(egress.GatewayImage); err != nil {
		return nil, err
	}
	if len(egress.Pins) > 0 && egress.Resolver == nil {
		return nil, ErrNoResolver
	}
	if err := checkRuntime(ctx, cli); err != nil {
		return nil, err
	}
	res, err := cli.NetworkCreate(ctx, name, client.NetworkCreateOptions{
		Driver: "bridge",
		Labels: map[string]string{flowLabel: flowID},
	})
	if err != nil {
		return nil, fmt.Errorf("sandbox: create flow network: %w", err)
	}
	d := &DockerSandbox{
		cli:        cli,
		spec:       spec,
		flowID:     flowID,
		networkID:  res.ID,
		volumeName: "pentagi-flow-" + flowID + "-work",
		pins:       egress.Pins,
		resolver:   egress.Resolver,
	}
	if err := d.startGateway(ctx, egress); err != nil {
		cleanup, cancel := cleanupContext(ctx)
		defer cancel()
		return nil, errors.Join(err, d.Close(cleanup))
	}
	return d, nil
}

// startGateway works out what the gateway must refuse, starts it on the flow network and
// waits until its rules are loaded. Until then no tool can run, so a flow never runs
// unfiltered. The control plane is the caller's list plus the flow bridge's own address,
// because the engine answers on that address. An allowance that reaches either is refused.
func (d *DockerSandbox) startGateway(ctx context.Context, egress Egress) error {
	if err := d.createWorkVolume(ctx); err != nil {
		return err
	}
	bridge, err := d.bridgeGateways(ctx)
	if err != nil {
		return err
	}
	d.controlPlane = append(slices.Clone(egress.ControlPlane), bridge...)
	allowed, err := egress.allowances(d.controlPlane)
	if err != nil {
		return err
	}
	pids := int64(gatewayPids)
	created, err := d.cli.ContainerCreate(ctx, client.ContainerCreateOptions{
		Config: &container.Config{
			Image:  egress.GatewayImage,
			Env:    gatewayEnv(allowed, d.controlPlane),
			Labels: map[string]string{flowLabel: d.flowID},
		},
		HostConfig: &container.HostConfig{
			NetworkMode:    container.NetworkMode(d.networkID),
			ReadonlyRootfs: true,
			CapDrop:        []string{"ALL"},
			CapAdd:         []string{"NET_ADMIN"},
			SecurityOpt:    []string{"no-new-privileges:true"},
			LogConfig:      jsonLogCap,
			Mounts:         []mount.Mount{{Type: mount.TypeVolume, Source: d.volumeName, Target: workRoot}},
			Resources:      container.Resources{Memory: gatewayMemory, MemorySwap: gatewayMemory, PidsLimit: &pids},
		},
	})
	if err != nil {
		return fmt.Errorf("sandbox: create egress gateway: %w", err)
	}
	d.gatewayID = created.ID
	if len(created.Warnings) > 0 {
		return ErrSettingsIgnored
	}
	if _, err := d.cli.ContainerStart(ctx, d.gatewayID, client.ContainerStartOptions{}); err != nil {
		return fmt.Errorf("sandbox: start egress gateway: %w", err)
	}
	return d.waitForRules(ctx)
}

// waitForRules polls the gateway until its health check passes, which it does only once the
// rules are loaded. A gateway that exits, turns unhealthy, or cannot be checked is refused
// at once, with the reason.
func (d *DockerSandbox) waitForRules(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, gatewayReadyTimeout)
	defer cancel()
	for {
		c, err := d.inspectGateway(ctx)
		if err != nil {
			return err
		}
		ready, err := gatewayState(c)
		if err != nil {
			return err
		}
		if ready {
			return nil
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("%w: no passing health check within %s", ErrGatewayNotReady, gatewayReadyTimeout)
		case <-time.After(gatewayPollInterval):
		}
	}
}

// gatewayState reads whether the gateway is ready to carry a flow. It returns an error once
// the gateway cannot become ready, and the error says why, from the engine's own record. A
// gateway whose first health check has not run yet is neither ready nor failed.
func gatewayState(c container.InspectResponse) (bool, error) {
	if c.State == nil || !c.State.Running {
		code := -1
		if c.State != nil {
			code = c.State.ExitCode
		}
		return false, fmt.Errorf("%w: it stopped with exit %d", ErrGatewayNotReady, code)
	}
	if c.State.Health == nil {
		return false, ErrGatewayNoHealthcheck
	}
	switch c.State.Health.Status {
	case container.Healthy:
		return true, nil
	case container.Unhealthy:
		return false, fmt.Errorf("%w: its health check failed: %s", ErrGatewayNotReady, lastHealthOutput(c.State.Health))
	}
	return false, nil
}

// lastHealthOutput returns the output of the latest health check, which says why the rules
// did not load.
func lastHealthOutput(h *container.Health) string {
	if len(h.Log) == 0 || h.Log[len(h.Log)-1] == nil {
		return "no output"
	}
	return strings.TrimSpace(h.Log[len(h.Log)-1].Output)
}

// bridgeGateways returns the flow network's gateway addresses as single-address prefixes.
// The engine owns those addresses and answers its API on them, so no tool may reach them.
// A network that reports none is refused, because nothing would then be denied there.
func (d *DockerSandbox) bridgeGateways(ctx context.Context) ([]netip.Prefix, error) {
	res, err := d.cli.NetworkInspect(ctx, d.networkID, client.NetworkInspectOptions{})
	if err != nil {
		return nil, fmt.Errorf("sandbox: inspect flow network: %w", err)
	}
	var out []netip.Prefix
	for _, c := range res.Network.IPAM.Config {
		if c.Gateway.IsValid() {
			out = append(out, netip.PrefixFrom(c.Gateway, c.Gateway.BitLen()))
		}
	}
	if len(out) == 0 {
		return nil, ErrNoBridgeGateway
	}
	return out, nil
}

// inspectGateway returns the gateway as the engine reports it now.
func (d *DockerSandbox) inspectGateway(ctx context.Context) (container.InspectResponse, error) {
	res, err := d.cli.ContainerInspect(ctx, d.gatewayID, client.ContainerInspectOptions{})
	if err != nil {
		return container.InspectResponse{}, fmt.Errorf("sandbox: inspect egress gateway: %w", err)
	}
	return res.Container, nil
}

// checkGateway refuses to run anything unless the gateway is still the one the driver
// started, carries the flow label, and is running with its rules loaded.
func (d *DockerSandbox) checkGateway(ctx context.Context) error {
	c, err := d.inspectGateway(ctx)
	if err != nil {
		return err
	}
	if c.ID != d.gatewayID || c.Config == nil || c.Config.Labels[flowLabel] != d.flowID {
		return ErrGatewayMismatch
	}
	ready, err := gatewayState(c)
	if err != nil {
		return err
	}
	if !ready {
		return ErrGatewayNotReady
	}
	return nil
}

// verifyPins re-resolves every pinned name. A name that answers with an address it did not
// have when the scope was checked stops the flow, so DNS rebinding cannot reach an
// unchecked address.
func (d *DockerSandbox) verifyPins(ctx context.Context) error {
	for _, p := range d.pins {
		if err := p.Verify(ctx, d.resolver); err != nil {
			return err
		}
	}
	return nil
}

// Allow adds one prefix to the flow's gateway while the flow runs. It applies the same
// checks as OpenFlow, so an allowance never reaches the control plane. The prefix is one
// argument to nft, never a shell string.
func (d *DockerSandbox) Allow(ctx context.Context, p netip.Prefix) error {
	if err := d.checkGateway(ctx); err != nil {
		return err
	}
	checked, err := checkAllowance(p, d.controlPlane)
	if err != nil {
		return err
	}
	set := "allow4"
	if checked.Addr().Is6() {
		set = "allow6"
	}
	return d.gatewayExec(ctx, []string{"nft", "add", "element", "inet", "egress", set, "{ " + checked.String() + " }"})
}

// gatewayExec runs argv in the gateway and waits for it to finish. A non-zero exit means the
// gateway refused the change, and the exit status says how: nft's own refusals and a missing
// binary exit differently.
func (d *DockerSandbox) gatewayExec(ctx context.Context, argv []string) error {
	created, err := d.cli.ExecCreate(ctx, d.gatewayID, client.ExecCreateOptions{Cmd: argv})
	if err != nil {
		return fmt.Errorf("sandbox: create gateway command: %w", err)
	}
	if _, err := d.cli.ExecStart(ctx, created.ID, client.ExecStartOptions{Detach: true}); err != nil {
		return fmt.Errorf("sandbox: start gateway command: %w", err)
	}
	for {
		res, err := d.cli.ExecInspect(ctx, created.ID, client.ExecInspectOptions{})
		if err != nil {
			return fmt.Errorf("sandbox: inspect gateway command: %w", err)
		}
		if !res.Running {
			if res.ExitCode != 0 {
				return fmt.Errorf("%w: exit %d", ErrAllowRefused, res.ExitCode)
			}
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(gatewayPollInterval):
		}
	}
}

// Exec runs command under sh -c in a new container that shares the gateway's namespace, and
// streams its output. The container is removed when the command ends, including after a
// timeout. A command that outlives its timeout returns ErrTimeout with the output it
// produced before then.
func (d *DockerSandbox) Exec(ctx context.Context, req ExecRequest) (res ExecResult, err error) {
	if err := req.Validate(); err != nil {
		return ExecResult{}, err
	}
	if err := d.checkNetwork(ctx); err != nil {
		return ExecResult{}, err
	}
	if err := d.checkGateway(ctx); err != nil {
		return ExecResult{}, err
	}
	if err := d.verifyPins(ctx); err != nil {
		return ExecResult{}, err
	}
	timeout := req.Timeout
	if timeout == 0 {
		timeout = defaultTimeout
	}
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	created, err := d.cli.ContainerCreate(runCtx, client.ContainerCreateOptions{
		Config: &container.Config{
			Image: string(d.spec.Image),
			User:  d.spec.User,
			// The command replaces the image's own entrypoint. Otherwise an image whose
			// entrypoint is a tool would run that tool with our string as its arguments.
			WorkingDir: workDir(req.Cwd),
			Entrypoint: []string{"sh", "-c"},
			Cmd:        []string{req.Command},
			Labels:     map[string]string{flowLabel: d.flowID},
		},
		HostConfig: d.hostConfig(),
	})
	if err != nil {
		return ExecResult{}, fmt.Errorf("sandbox: create container: %w", err)
	}
	if len(created.Warnings) > 0 {
		// The runtime dropped a setting it cannot enforce, such as a limit. Refuse to run
		// without it, and remove the container that was made.
		return ExecResult{}, errors.Join(ErrSettingsIgnored, d.remove(created.ID))
	}
	id := created.ID
	defer func() {
		if rmErr := d.remove(id); rmErr != nil {
			err = errors.Join(err, rmErr)
		}
	}()

	if _, err := d.cli.ContainerStart(runCtx, id, client.ContainerStartOptions{}); err != nil {
		return ExecResult{}, timeoutErr(runCtx, fmt.Errorf("sandbox: start container: %w", err))
	}
	logs, err := d.cli.ContainerLogs(runCtx, id, client.ContainerLogsOptions{
		ShowStdout: true,
		ShowStderr: true,
		Follow:     true,
	})
	if err != nil {
		return ExecResult{}, timeoutErr(runCtx, fmt.Errorf("sandbox: attach output: %w", err))
	}
	defer func() { _ = logs.Close() }()

	sink := newOutputSink(req.OnOutput)
	stdout := &holdback{emit: func(s string) { sink.write(StreamStdout, s) }}
	stderr := &holdback{emit: func(s string) { sink.write(StreamStderr, s) }}
	_, copyErr := stdcopy.StdCopy(stdout, stderr, logs)
	stdout.flush()
	stderr.flush()

	if runCtx.Err() == context.DeadlineExceeded {
		return sink.result(-1), ErrTimeout
	}
	if copyErr != nil {
		return sink.result(-1), fmt.Errorf("sandbox: read output: %w", copyErr)
	}
	code, err := d.exitCode(runCtx, id)
	if err != nil {
		return sink.result(-1), timeoutErr(runCtx, err)
	}
	return sink.result(code), nil
}

// Close removes the gateway, then the flow network, then the work volume the gateway held.
// The volume goes last, so it is never removed while a container still uses it. Tool
// containers are removed as each command ends.
func (d *DockerSandbox) Close(ctx context.Context) error {
	var errs []error
	if d.gatewayID != "" {
		if err := removeContainer(ctx, d.cli, d.gatewayID); err != nil {
			errs = append(errs, err)
		}
	}
	if _, err := d.cli.NetworkRemove(ctx, d.networkID, client.NetworkRemoveOptions{}); err != nil {
		errs = append(errs, fmt.Errorf("sandbox: remove flow network: %w", err))
	}
	if d.volumeOwned {
		if _, err := d.cli.VolumeRemove(ctx, d.volumeName, client.VolumeRemoveOptions{}); err != nil {
			errs = append(errs, fmt.Errorf("sandbox: remove work volume: %w", err))
		}
	}
	return errors.Join(errs...)
}

// cleanupContext keeps a cleanup running after ctx has ended, within its own deadline.
func cleanupContext(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.WithoutCancel(ctx), cleanupTimeout)
}

// ReapFlowResources removes every container and network the driver labelled. A backend
// that stopped before its cleanup ran leaves them behind, and nothing else removes them.
// Call it before accepting work, and when halting all flows. Containers go first, because
// the daemon will not remove a network that still has containers on it. Each failure is
// reported, and one failure does not stop the rest, so a leftover is never silent.
func ReapFlowResources(ctx context.Context, cli *client.Client) error {
	labelled := client.Filters{"label": {flowLabel: true}}
	containers, err := cli.ContainerList(ctx, client.ContainerListOptions{All: true, Filters: labelled})
	if err != nil {
		return fmt.Errorf("sandbox: list flow containers: %w", err)
	}
	var errs []error
	for _, c := range containers.Items {
		if err := removeContainer(ctx, cli, c.ID); err != nil {
			errs = append(errs, err)
		}
	}
	networks, err := cli.NetworkList(ctx, client.NetworkListOptions{Filters: labelled})
	if err != nil {
		errs = append(errs, fmt.Errorf("sandbox: list flow networks: %w", err))
		return errors.Join(errs...)
	}
	for _, n := range networks.Items {
		if _, err := cli.NetworkRemove(ctx, n.ID, client.NetworkRemoveOptions{}); err != nil {
			errs = append(errs, fmt.Errorf("sandbox: remove network %s: %w", n.ID, err))
		}
	}
	volumes, err := cli.VolumeList(ctx, client.VolumeListOptions{Filters: labelled})
	if err != nil {
		errs = append(errs, fmt.Errorf("sandbox: list flow volumes: %w", err))
		return errors.Join(errs...)
	}
	for _, v := range volumes.Items {
		if _, err := cli.VolumeRemove(ctx, v.Name, client.VolumeRemoveOptions{}); err != nil {
			errs = append(errs, fmt.Errorf("sandbox: remove volume %s: %w", v.Name, err))
		}
	}
	return errors.Join(errs...)
}

// checkRuntime refuses a daemon that cannot give the isolation this driver relies on: an
// engine older than 28, which the driver is not built for, or one without seccomp, which
// spec §12 requires. An engine version that cannot be read is refused.
func checkRuntime(ctx context.Context, cli *client.Client) error {
	res, err := cli.Info(ctx, client.InfoOptions{})
	if err != nil {
		return fmt.Errorf("sandbox: read engine info: %w", err)
	}
	major, err := strconv.Atoi(strings.SplitN(res.Info.ServerVersion, ".", 2)[0])
	seccomp := slices.ContainsFunc(res.Info.SecurityOptions, func(o string) bool {
		return strings.HasPrefix(o, "name=seccomp")
	})
	if err != nil || major < 28 || !seccomp {
		return ErrRuntimeNotHardened
	}
	return nil
}

// checkNetwork refuses to run anything unless the flow network still has the ID, name,
// driver and label the driver gave it. The gateway joins this network, so it must be the
// one the driver made.
func (d *DockerSandbox) checkNetwork(ctx context.Context) error {
	res, err := d.cli.NetworkInspect(ctx, d.networkID, client.NetworkInspectOptions{})
	if err != nil {
		return fmt.Errorf("sandbox: inspect flow network: %w", err)
	}
	n := res.Network
	if n.ID != d.networkID || n.Name != d.spec.Network || n.Driver != "bridge" || n.Labels[flowLabel] != d.flowID {
		return ErrNetworkMismatch
	}
	return nil
}

// hostConfig carries the hardening. None of these settings can come from the caller. The
// container joins the gateway's network namespace by the gateway's ID, so it has no network
// of its own and every packet it sends passes the gateway's firewall. Memory swap is set
// equal to memory, so a tool cannot spill past its limit.
func (d *DockerSandbox) hostConfig() *container.HostConfig {
	pids := d.spec.PidsLimit
	return &container.HostConfig{
		NetworkMode:    container.NetworkMode("container:" + d.gatewayID),
		VolumesFrom:    []string{d.gatewayID + ":rw"},
		ReadonlyRootfs: true,
		CapDrop:        []string{"ALL"},
		SecurityOpt:    []string{"no-new-privileges:true"},
		Tmpfs:          map[string]string{"/tmp": "rw,noexec,nosuid,size=64m"},
		LogConfig:      jsonLogCap,
		Resources: container.Resources{
			Memory:     d.spec.MemoryBytes,
			MemorySwap: d.spec.MemoryBytes,
			NanoCPUs:   d.spec.NanoCPUs,
			PidsLimit:  &pids,
		},
	}
}

// timeoutErr turns a failure into ErrTimeout when the command's deadline has passed, and
// returns the failure unchanged otherwise. Exec's deferred removal stops the container, so
// a timed-out step needs no separate kill.
func timeoutErr(runCtx context.Context, err error) error {
	if runCtx.Err() == context.DeadlineExceeded {
		return ErrTimeout
	}
	return err
}

// exitCode waits for the container to stop and returns its exit status.
func (d *DockerSandbox) exitCode(ctx context.Context, id string) (int, error) {
	wait := d.cli.ContainerWait(ctx, id, client.ContainerWaitOptions{
		Condition: container.WaitConditionNotRunning,
	})
	select {
	case res := <-wait.Result:
		return int(res.StatusCode), nil
	case err := <-wait.Error:
		return -1, fmt.Errorf("sandbox: wait for container: %w", err)
	case <-ctx.Done():
		return -1, ctx.Err()
	}
}

// remove deletes a container and its anonymous volumes, with force, so a container that is
// still running is stopped first. It runs on its own context, because the command's context
// may already have expired.
func (d *DockerSandbox) remove(id string) error {
	ctx, cancel := context.WithTimeout(context.Background(), removeTimeout)
	defer cancel()
	return removeContainer(ctx, d.cli, id)
}

// removeContainer deletes a container and its anonymous volumes, with force, so a container
// that is still running is stopped first.
func removeContainer(ctx context.Context, cli *client.Client, id string) error {
	if _, err := cli.ContainerRemove(ctx, id, client.ContainerRemoveOptions{Force: true, RemoveVolumes: true}); err != nil {
		return fmt.Errorf("sandbox: remove container %s: %w", id, err)
	}
	return nil
}

// holdback forwards output in whole characters. A chunk can end inside a multi-byte
// character, so those bytes wait for the next chunk. flush sends whatever remains.
type holdback struct {
	pending []byte
	emit    func(string)
}

func (h *holdback) Write(p []byte) (int, error) {
	buf := append(h.pending, p...)
	cut := len(buf)
	for i := len(buf) - 1; i >= 0 && i >= len(buf)-utf8.UTFMax; i-- {
		if utf8.RuneStart(buf[i]) {
			if !utf8.FullRune(buf[i:]) {
				cut = i
			}
			break
		}
	}
	if cut > 0 {
		h.emit(string(buf[:cut]))
	}
	h.pending = append([]byte(nil), buf[cut:]...)
	return len(p), nil
}

func (h *holdback) flush() {
	if len(h.pending) > 0 {
		h.emit(string(h.pending))
		h.pending = nil
	}
}
