package sandbox

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/moby/moby/api/pkg/stdcopy"
	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/client"
)

// This file runs tool commands in Docker containers. Each container is built from a
// ContainerSpec (policy.go) that the caller cannot weaken, on the flow network this
// driver created. The Docker client is the only path to the daemon, and it is given
// an endpoint from the caller. Nothing here mounts a host path or the Docker socket.

var (
	// ErrImageNotAllowed means the image is pinned but not on the allowlist.
	ErrImageNotAllowed = errors.New("sandbox: image is not on the allowlist")
	// ErrNetworkMismatch means the flow network is not the one this driver created.
	ErrNetworkMismatch = errors.New("sandbox: flow network is not the one this driver created")
	// ErrRuntimeNotHardened means the daemon cannot give the isolation the driver relies
	// on: an engine older than 28, or one without seccomp.
	ErrRuntimeNotHardened = errors.New("sandbox: Docker Engine 28 or newer with seccomp is required")
	// ErrSettingsIgnored means the runtime reported that it ignored a setting, so the
	// container was removed rather than run without that setting.
	ErrSettingsIgnored = errors.New("sandbox: the runtime ignored a hardening or limit setting")
	// ErrTimeout means the command outlived its timeout. Its container is removed, which
	// stops it, and the output it produced before then is returned with the error.
	ErrTimeout = errors.New("sandbox: command timed out and its container was removed")
	// ErrFileNotSupported means file operations are not available yet.
	ErrFileNotSupported = errors.New("sandbox: file operations are not available yet")
)

const (
	// flowLabel marks the flow network and the containers on it, so the driver can
	// recognise its own.
	flowLabel = "pentagi.flow"
	// gatewayModeKey selects the isolated gateway mode. Without it, an internal network
	// still gets a gateway address on the host, and a container can reach host services
	// listening on that address, including services bound to 0.0.0.0. The mode needs
	// Engine 28 or newer, which checkRuntime enforces.
	gatewayModeKey = "com.docker.network.bridge.gateway_mode_ipv4"
	// defaultTimeout applies when a request sets no timeout (spec §16).
	defaultTimeout = 1200 * time.Second
	// removeTimeout bounds the removal call, which runs after the command's context
	// has ended.
	removeTimeout = 10 * time.Second
)

// DockerSandbox runs one flow's commands in hardened containers on the flow network
// it created. It implements Sandbox. File operations are not available yet.
type DockerSandbox struct {
	cli       *client.Client
	spec      ContainerSpec
	flowID    string
	networkID string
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

// OpenFlow checks that the daemon can isolate a flow, creates the flow's network, and
// returns a sandbox bound to it. The network name is derived from the flow ID, so a
// caller cannot point the driver at a network it did not create.
func OpenFlow(ctx context.Context, cli *client.Client, flowID string, spec ContainerSpec, allow ImageAllowlist) (*DockerSandbox, error) {
	name := "pentagi-flow-" + flowID
	spec.Network = name
	if err := spec.Validate(); err != nil {
		return nil, err
	}
	if !allow.Allows(spec.Image) {
		return nil, ErrImageNotAllowed
	}
	if err := checkRuntime(ctx, cli); err != nil {
		return nil, err
	}
	// Internal with the isolated gateway mode: no route outside the flow, and no gateway
	// address on the host for a container to reach. Until the egress gateway (Phase 3d)
	// is built, a tool cannot reach the internet or the host through this network.
	res, err := cli.NetworkCreate(ctx, name, client.NetworkCreateOptions{
		Driver:   "bridge",
		Internal: true,
		Options:  map[string]string{gatewayModeKey: "isolated"},
		Labels:   map[string]string{flowLabel: flowID},
	})
	if err != nil {
		return nil, fmt.Errorf("sandbox: create flow network: %w", err)
	}
	return &DockerSandbox{cli: cli, spec: spec, flowID: flowID, networkID: res.ID}, nil
}

// Exec runs command under sh -c in a new container and streams its output. The
// container is removed when the command ends, including after a timeout. A command
// that outlives its timeout returns ErrTimeout with the output it produced before then.
func (d *DockerSandbox) Exec(ctx context.Context, req ExecRequest) (res ExecResult, err error) {
	if err := req.Validate(); err != nil {
		return ExecResult{}, err
	}
	if err := d.checkNetwork(ctx); err != nil {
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

// File is not available yet. File tools arrive with the rest of the tool set.
func (*DockerSandbox) File(context.Context, FileRequest) (FileResult, error) {
	return FileResult{}, ErrFileNotSupported
}

// Close removes the flow network. Containers are removed as each command ends.
func (d *DockerSandbox) Close(ctx context.Context) error {
	if _, err := d.cli.NetworkRemove(ctx, d.networkID, client.NetworkRemoveOptions{}); err != nil {
		return fmt.Errorf("sandbox: remove flow network: %w", err)
	}
	return nil
}

// ReapFlowResources removes every container and network the driver labelled. A backend
// that stopped before its cleanup ran leaves them behind, and nothing else removes them.
// Call it before accepting work, and when halting all flows. Containers go first,
// because the daemon will not remove a network that still has containers on it. Each
// failure is reported, and one failure does not stop the rest, so a leftover is never
// silent.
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
	return errors.Join(errs...)
}

// checkRuntime refuses a daemon that cannot give the isolation this driver relies on:
// an engine older than 28, which lacks the isolated gateway mode, or one without
// seccomp, which spec §12 requires. An engine version that cannot be read is refused.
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

// checkNetwork refuses to run anything unless the network still has the ID, name,
// driver, internal flag, gateway mode and label the driver gave it. The network is
// joined by ID, so this check and the join refer to the same network.
func (d *DockerSandbox) checkNetwork(ctx context.Context) error {
	res, err := d.cli.NetworkInspect(ctx, d.networkID, client.NetworkInspectOptions{})
	if err != nil {
		return fmt.Errorf("sandbox: inspect flow network: %w", err)
	}
	n := res.Network
	if n.ID != d.networkID || n.Name != d.spec.Network || n.Driver != "bridge" || !n.Internal ||
		n.Options[gatewayModeKey] != "isolated" || n.Labels[flowLabel] != d.flowID {
		return ErrNetworkMismatch
	}
	return nil
}

// hostConfig carries the hardening. None of these settings can come from the caller.
// The container joins the network by ID, the one checkNetwork verified. Memory swap is
// set equal to memory, so a tool cannot spill past its limit.
func (d *DockerSandbox) hostConfig() *container.HostConfig {
	pids := d.spec.PidsLimit
	return &container.HostConfig{
		NetworkMode:    container.NetworkMode(d.networkID),
		ReadonlyRootfs: true,
		CapDrop:        []string{"ALL"},
		SecurityOpt:    []string{"no-new-privileges:true"},
		Tmpfs:          map[string]string{"/tmp": "rw,noexec,nosuid,size=64m"},
		// The daemon writes container logs to the host disk. Without a cap, a noisy tool
		// fills that disk, and every other service with it.
		LogConfig: container.LogConfig{
			Type:   "json-file",
			Config: map[string]string{"max-size": "1m", "max-file": "1"},
		},
		Resources: container.Resources{
			Memory:     d.spec.MemoryBytes,
			MemorySwap: d.spec.MemoryBytes,
			NanoCPUs:   d.spec.NanoCPUs,
			PidsLimit:  &pids,
		},
	}
}

// timeoutErr turns a failure into ErrTimeout when the command's deadline has passed,
// and returns the failure unchanged otherwise. Exec's deferred removal stops the
// container, so a timed-out step needs no separate kill.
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

// remove deletes a container and its anonymous volumes, with force, so a container
// that is still running is stopped first. It runs on its own context, because the
// command's context may already have expired.
func (d *DockerSandbox) remove(id string) error {
	ctx, cancel := context.WithTimeout(context.Background(), removeTimeout)
	defer cancel()
	return removeContainer(ctx, d.cli, id)
}

// removeContainer deletes a container and its anonymous volumes, with force, so a
// container that is still running is stopped first.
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
