package sandbox

import (
	"context"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"
)

// TestLiveNmapScansOnlyTheAllowedTarget is the Phase 3g gate on a real engine. nmap, running
// in the sandbox, finds an allowed listener open and streams its output while it runs. It
// does not find an unallowed listener open, because the gateway never lets it through. A
// name outside the flow does not resolve.
func TestLiveNmapScansOnlyTheAllowedTarget(t *testing.T) {
	host, certs, labImage, gateway := liveEngine(t)
	nmapImage := os.Getenv("PENTAGI_LIVE_NMAP")
	if nmapImage == "" {
		t.Skip("set PENTAGI_LIVE_NMAP to the nmap image loaded into the engine")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()

	cli, err := NewEngineClient(host, certs)
	if err != nil {
		t.Fatal(err)
	}
	const flowID = "live-nmap"
	d := liveFlow(ctx, t, cli, nmapImage, gateway, flowID)
	network := "pentagi-flow-" + flowID

	inScope, _ := startLab(ctx, t, cli, labImage, flowID, network)
	outOfScope, _ := startLab(ctx, t, cli, labImage, flowID, network)
	if err := d.Allow(ctx, netip.MustParsePrefix(inScope+"/32")); err != nil {
		t.Fatalf("Allow(%s) = %v", inScope, err)
	}
	// Both listeners must be up before a refusal means anything.
	for _, addr := range []string{inScope, outOfScope} {
		waitListening(ctx, t, d, labImage, addr)
	}

	const scan = "nmap -Pn -sT -p 8080 --host-timeout 30s "
	var streamed int
	res, err := d.Exec(ctx, ExecRequest{
		Command:  scan + inScope,
		Timeout:  2 * time.Minute,
		OnOutput: func(Stream, string) { streamed++ },
	})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(res.Stdout, "8080/tcp open") {
		t.Fatalf("nmap did not find the in-scope port open: %s", res.Stdout)
	}
	if streamed == 0 {
		t.Error("nmap's output was not streamed while it ran")
	}

	res, err = d.Exec(ctx, ExecRequest{Command: scan + outOfScope, Timeout: 2 * time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(res.Stdout, "8080/tcp open") {
		t.Fatalf("nmap found an out-of-scope port open: %s", res.Stdout)
	}

	res, err = d.Exec(ctx, ExecRequest{Command: scan + "egress-test.invalid", Timeout: 2 * time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(res.Stdout+res.Stderr, "Failed to resolve") {
		t.Fatalf("a name outside the flow was not refused: %+v", res)
	}
}

// waitListening retries an unfiltered connection until the listener at addr answers. It
// fails the test if the listener never comes up.
func waitListening(ctx context.Context, t *testing.T, d *DockerSandbox, image, addr string) {
	t.Helper()
	for range 20 {
		code, err := d.unfilteredRun(ctx, image, connectCommand(addr))
		if err != nil {
			t.Fatal(err)
		}
		if code == 0 {
			return
		}
		time.Sleep(250 * time.Millisecond)
	}
	t.Fatalf("the listener at %s never came up", addr)
}
