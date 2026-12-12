package sandbox

import (
	"context"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/client"
)

// liveEngine reads the environment that names a real engine. The live tests are skipped
// unless all of it is set, so CI stays deterministic. The engine must already hold the
// tool image and the gateway image, loaded from the repository.
func liveEngine(t *testing.T) (host, certs, image, gateway string) {
	t.Helper()
	host = os.Getenv("PENTAGI_LIVE_DOCKER")
	certs = os.Getenv("PENTAGI_LIVE_CERTS")
	image = os.Getenv("PENTAGI_LIVE_IMAGE")
	gateway = os.Getenv("PENTAGI_LIVE_GATEWAY")
	if host == "" || certs == "" || image == "" || gateway == "" {
		t.Skip("set PENTAGI_LIVE_DOCKER, PENTAGI_LIVE_CERTS, PENTAGI_LIVE_IMAGE and PENTAGI_LIVE_GATEWAY to run against a real engine")
	}
	return host, certs, image, gateway
}

// TestLiveSelfTestPassesOnARealEngine runs the isolation self-test on a real container.
func TestLiveSelfTestPassesOnARealEngine(t *testing.T) {
	host, certs, image, gateway := liveEngine(t)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()

	cli, err := NewEngineClient(host, certs)
	if err != nil {
		t.Fatal(err)
	}
	ref, err := ParseImageRef(image)
	if err != nil {
		t.Fatal(err)
	}
	spec, err := NewContainerSpec(ref, "pentagi-flow-selftest")
	if err != nil {
		t.Fatal(err)
	}
	d, err := OpenFlow(ctx, cli, "selftest", spec, mustAllowlist(t, ref), Egress{GatewayImage: gateway})
	if err != nil {
		t.Fatalf("OpenFlow = %v", err)
	}
	t.Cleanup(func() {
		if err := d.Close(context.Background()); err != nil {
			t.Errorf("close the self-test flow: %v", err)
		}
	})
	if err := SelfTest(ctx, d); err != nil {
		t.Fatalf("SelfTest on a real container = %v", err)
	}
	if err := d.refusesListener(ctx, image); err != nil {
		t.Fatalf("refusesListener on a real container = %v", err)
	}
}

// liveFlow opens a flow on the real engine. When the test ends, the reaper removes the
// flow's containers, labs included, and then its network.
func liveFlow(ctx context.Context, t *testing.T, cli *client.Client, image, gateway, flowID string) *DockerSandbox {
	t.Helper()
	ref, err := ParseImageRef(image)
	if err != nil {
		t.Fatal(err)
	}
	spec, err := NewContainerSpec(ref, "pentagi-flow-"+flowID)
	if err != nil {
		t.Fatal(err)
	}
	if err := ReapFlowResources(ctx, cli); err != nil {
		t.Fatalf("clear leftovers from an earlier run: %v", err)
	}
	t.Cleanup(func() {
		if err := ReapFlowResources(context.Background(), cli); err != nil {
			t.Errorf("clean up the live flow: %v", err)
		}
	})
	d, err := OpenFlow(ctx, cli, flowID, spec, mustAllowlist(t, ref), Egress{GatewayImage: gateway})
	if err != nil {
		t.Fatalf("OpenFlow = %v", err)
	}
	return d
}

// TestLiveFlowRunsCommandsOnARealEngine drives a real Docker Engine through the driver.
// The commands touch nothing outside the flow's gateway.
func TestLiveFlowRunsCommandsOnARealEngine(t *testing.T) {
	host, certs, image, gateway := liveEngine(t)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()

	cli, err := NewEngineClient(host, certs)
	if err != nil {
		t.Fatal(err)
	}
	d := liveFlow(ctx, t, cli, image, gateway, "live")

	// The tool runs as the unprivileged user and its output comes back.
	res, err := d.Exec(ctx, ExecRequest{Command: "echo hello; id -u"})
	if err != nil || res.ExitCode != 0 || !strings.Contains(res.Stdout, "hello") || !strings.Contains(res.Stdout, "65534") {
		t.Fatalf("tool run = %+v, %v; want hello and uid 65534 with exit 0", res, err)
	}

	// The fetch tool must exist, or a failed fetch would prove nothing.
	res, err = d.Exec(ctx, ExecRequest{Command: "command -v wget"})
	if err != nil || res.ExitCode != 0 {
		t.Fatalf("wget is missing from the image, so the egress check cannot run: %+v, %v", res, err)
	}
	// 192.0.2.0/24 is documentation space that no host answers. Nothing is allowed, so the
	// gateway drops the request before it leaves.
	res, err = d.Exec(ctx, ExecRequest{Command: "wget -q -T 5 -O /dev/null http://192.0.2.10/"})
	if err != nil {
		t.Fatal(err)
	}
	if res.ExitCode == 0 {
		t.Fatal("the tool reached an address that was never allowed")
	}

	// The root filesystem is read-only: the write fails with that error, not a
	// permission error, and /tmp is the one writable place.
	res, err = d.Exec(ctx, ExecRequest{Command: "touch /etc/pentagi-probe"})
	if err != nil || res.ExitCode == 0 || !strings.Contains(res.Stderr, "Read-only file system") {
		t.Fatalf("the root filesystem is not read-only: %+v, %v", res, err)
	}
	res, err = d.Exec(ctx, ExecRequest{Command: "touch /tmp/probe && echo ok"})
	if err != nil || res.ExitCode != 0 || !strings.Contains(res.Stdout, "ok") {
		t.Fatalf("writing to /tmp failed: %+v, %v", res, err)
	}

	if err := d.Close(ctx); err != nil {
		t.Fatalf("Close = %v", err)
	}
}

// startLab starts a listener on the flow network. It returns the lab's address and name on
// that network. The lab is labelled with the flow, so the reaper clears it too.
func startLab(ctx context.Context, t *testing.T, cli *client.Client, image, flowID, network string) (addr, name string) {
	t.Helper()
	created, err := cli.ContainerCreate(ctx, client.ContainerCreateOptions{
		Config: &container.Config{
			Image:      image,
			Entrypoint: []string{"sh", "-c"},
			Cmd:        []string{"while true; do echo ok | nc -l -p 8080; done"},
			Labels:     map[string]string{flowLabel: flowID},
		},
		HostConfig: &container.HostConfig{NetworkMode: container.NetworkMode(network)},
	})
	if err != nil {
		t.Fatalf("create lab: %v", err)
	}
	if _, err := cli.ContainerStart(ctx, created.ID, client.ContainerStartOptions{}); err != nil {
		t.Fatalf("start lab: %v", err)
	}
	inspected, err := cli.ContainerInspect(ctx, created.ID, client.ContainerInspectOptions{})
	if err != nil {
		t.Fatalf("inspect lab: %v", err)
	}
	return inspected.Container.NetworkSettings.Networks[network].IPAddress.String(),
		strings.TrimPrefix(inspected.Container.Name, "/")
}

// TestLiveEgressReachesOnlyTheAllowedAddress is the Phase 3d gate on a real engine. A lab
// listener is allowed and must be reached. A second listener on the same network is not
// allowed and must be refused, and an unfiltered container must reach it, so the refusal
// is the gateway's doing. A lab's name must not resolve from a tool, because tools are given
// addresses and the gateway refuses the embedded resolver.
func TestLiveEgressReachesOnlyTheAllowedAddress(t *testing.T) {
	host, certs, image, gateway := liveEngine(t)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()

	cli, err := NewEngineClient(host, certs)
	if err != nil {
		t.Fatal(err)
	}
	const flowID = "live-egress"
	d := liveFlow(ctx, t, cli, image, gateway, flowID)
	network := "pentagi-flow-" + flowID

	allowed, _ := startLab(ctx, t, cli, image, flowID, network)
	refused, refusedName := startLab(ctx, t, cli, image, flowID, network)
	if err := d.Allow(ctx, netip.MustParsePrefix(allowed+"/32")); err != nil {
		t.Fatalf("Allow(%s) = %v", allowed, err)
	}

	// The listeners need a moment to start, so the first attempts may fail.
	var reached bool
	for range 20 {
		res, err := d.Exec(ctx, ExecRequest{Command: connectCommand(allowed)})
		if err != nil {
			t.Fatal(err)
		}
		if reached = res.ExitCode == 0; reached {
			break
		}
		time.Sleep(250 * time.Millisecond)
	}
	if !reached {
		t.Fatalf("the allowed listener %s was not reached", allowed)
	}

	code, err := d.unfilteredRun(ctx, image, connectCommand(refused))
	if err != nil {
		t.Fatal(err)
	}
	if code != 0 {
		t.Fatalf("the listener %s is not up, so a refusal would prove nothing", refused)
	}
	res, err := d.Exec(ctx, ExecRequest{Command: connectCommand(refused)})
	if err != nil {
		t.Fatal(err)
	}
	if res.ExitCode == 0 {
		t.Fatalf("the listener %s was reached without an allowance", refused)
	}

	// The lookup must work from a container the gateway does not filter. Otherwise a missing
	// nslookup would look the same as a refused resolver.
	if code, err := d.unfilteredRun(ctx, image, "nslookup "+refusedName+" >/dev/null 2>&1"); err != nil || code != 0 {
		t.Fatalf("the lab's name does not resolve from an unfiltered container: exit %d, %v", code, err)
	}
	res, err = d.Exec(ctx, ExecRequest{Command: "nslookup " + refusedName + " >/dev/null 2>&1"})
	if err != nil || res.ExitCode == 0 {
		t.Fatalf("a lab's name resolved from a tool: %+v, %v", res, err)
	}
}

// TestLiveEngineAPIIsNotReachableFromAFlow checks that the engine's API does not answer on
// the flow bridge's own address. A container on the flow network, which no gateway filters,
// must fail to connect to it. The engine answers on every address it has, so this is the
// engine's firewall at work, not the gateway's.
func TestLiveEngineAPIIsNotReachableFromAFlow(t *testing.T) {
	host, certs, image, gateway := liveEngine(t)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()

	cli, err := NewEngineClient(host, certs)
	if err != nil {
		t.Fatal(err)
	}
	d := liveFlow(ctx, t, cli, image, gateway, "live-api")
	bridge, err := d.bridgeGateways(ctx)
	if err != nil {
		t.Fatal(err)
	}
	code, err := d.unfilteredRun(ctx, image, "nc -w 3 "+bridge[0].Addr().String()+" 2376 </dev/null >/dev/null 2>&1")
	if err != nil {
		t.Fatal(err)
	}
	if code == 0 {
		t.Fatalf("the engine's API answered on the flow bridge address %s", bridge[0].Addr())
	}
}
