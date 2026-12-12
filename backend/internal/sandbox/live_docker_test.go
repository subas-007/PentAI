package sandbox

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"
)

// TestLiveSelfTestPassesOnARealEngine runs the isolation self-test on a real container.
// Like the test below, it is skipped unless the environment names an engine.
func TestLiveSelfTestPassesOnARealEngine(t *testing.T) {
	host := os.Getenv("PENTAGI_LIVE_DOCKER")
	certs := os.Getenv("PENTAGI_LIVE_CERTS")
	image := os.Getenv("PENTAGI_LIVE_IMAGE")
	if host == "" || certs == "" || image == "" {
		t.Skip("set PENTAGI_LIVE_DOCKER, PENTAGI_LIVE_CERTS and PENTAGI_LIVE_IMAGE to run against a real engine")
	}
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
	d, err := OpenFlow(ctx, cli, "selftest", spec, mustAllowlist(t, ref))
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
}

// TestLiveFlowRunsCommandsOnARealEngine drives a real Docker Engine through the driver.
// It is skipped unless the environment names the engine, so CI stays deterministic. The
// engine must already hold the image, which must be digest-pinned and on the allowlist.
// The commands touch nothing outside the flow's container.
func TestLiveFlowRunsCommandsOnARealEngine(t *testing.T) {
	host := os.Getenv("PENTAGI_LIVE_DOCKER")
	certs := os.Getenv("PENTAGI_LIVE_CERTS")
	image := os.Getenv("PENTAGI_LIVE_IMAGE")
	if host == "" || certs == "" || image == "" {
		t.Skip("set PENTAGI_LIVE_DOCKER, PENTAGI_LIVE_CERTS and PENTAGI_LIVE_IMAGE to run against a real engine")
	}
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
	spec, err := NewContainerSpec(ref, "pentagi-flow-live")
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

	d, err := OpenFlow(ctx, cli, "live", spec, mustAllowlist(t, ref))
	if err != nil {
		t.Fatalf("OpenFlow = %v", err)
	}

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
	// The flow network has no route outside the flow, so a fetch from the tool fails.
	res, err = d.Exec(ctx, ExecRequest{Command: "wget -q -T 5 -O /dev/null http://example.com"})
	if err != nil {
		t.Fatal(err)
	}
	if res.ExitCode == 0 {
		t.Fatal("the tool reached the internet from an internal flow network")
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
