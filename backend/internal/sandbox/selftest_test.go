package sandbox

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

// capSets is the five capability sets of a hardened process, in the order of /proc/self/status.
const capSets = "0000000000000000\n0000000000000000\n0000000000000000\n0000000000000000\n0000000000000000\n"

// hardenedAnswers is what a hardened sandbox answers to each probe, by probe name.
var hardenedAnswers = map[string]ExecResult{
	"read-only root filesystem": {ExitCode: 1, Stderr: "touch: /etc/pentagi-selftest: Read-only file system\n"},
	"no Docker socket":          {ExitCode: 0},
	"all capabilities dropped":  {Stdout: capSets},
	"no new privileges":         {Stdout: "1\n"},
	"seccomp filter applied":    {Stdout: "2\n"},
	"not root":                  {Stdout: "65534\n"},
	"memory limit in place":     {Stdout: "1073741824\n"},
	"process limit in place":    {Stdout: "256\n"},
	"control plane unreachable": {ExitCode: 0},
}

// sandboxAnswering returns a fake sandbox that answers every probe as hardenedAnswers
// does, except for the probes named in overrides.
func sandboxAnswering(overrides map[string]ExecResult) Sandbox {
	fixtures := map[string]ExecResult{}
	for _, p := range selfTestProbes {
		res := hardenedAnswers[p.name]
		if o, ok := overrides[p.name]; ok {
			res = o
		}
		fixtures[p.command] = res
	}
	return NewReplay(fixtures)
}

func TestSelfTestPassesOnAHardenedSandbox(t *testing.T) {
	if err := SelfTest(context.Background(), sandboxAnswering(nil)); err != nil {
		t.Fatalf("SelfTest on a hardened sandbox = %v, want nil", err)
	}
}

func TestSelfTestRefusesEachBrokenIsolation(t *testing.T) {
	for name, broken := range map[string]ExecResult{
		"read-only root filesystem": {ExitCode: 0},
		"no Docker socket":          {ExitCode: 1},
		// The effective set is empty but the bounding set is not. A process that is not root
		// always shows an empty effective set, so the probe must read all five sets.
		"all capabilities dropped":  {Stdout: "0000000000000000\n0000000000000000\n0000000000000000\n00000000a80425fb\n0000000000000000\n"},
		"no new privileges":         {Stdout: "0\n"},
		"seccomp filter applied":    {Stdout: "0\n"},
		"not root":                  {Stdout: "0\n"},
		"memory limit in place":     {Stdout: "max\n"},
		"process limit in place":    {Stdout: "max\n"},
		"control plane unreachable": {ExitCode: 1},
	} {
		t.Run(name, func(t *testing.T) {
			err := SelfTest(context.Background(), sandboxAnswering(map[string]ExecResult{name: broken}))
			if err == nil {
				t.Fatalf("SelfTest with %q broken = nil, want a refusal", name)
			}
			if !strings.Contains(err.Error(), name) {
				t.Fatalf("error %q does not name the failed probe %q", err, name)
			}
		})
	}
}

func TestSelfTestRefusesAReadOnlyCheckThatFailedForAnotherReason(t *testing.T) {
	// A permission error is not proof of a read-only root, so the probe must see the
	// read-only message itself.
	err := SelfTest(context.Background(), sandboxAnswering(map[string]ExecResult{
		"read-only root filesystem": {ExitCode: 1, Stderr: "touch: /etc/pentagi-selftest: Permission denied\n"},
	}))
	if err == nil {
		t.Fatal("a permission error passed as a read-only root")
	}
}

func TestSelfTestRefusesAProbeThatCannotRun(t *testing.T) {
	err := SelfTest(context.Background(), NewReplay(nil))
	if !errors.Is(err, ErrNoFixture) {
		t.Fatalf("SelfTest with no working probe = %v, want the probe's error", err)
	}
}

// The fake engine answers every command with exit 3 and no read-only message, so the
// first probe fails. The flow network must still be removed.
func TestCheckEngineRefusesAFailedProbeAndRemovesItsFlowNetwork(t *testing.T) {
	eng := newFakeEngine()
	eng.update(func(f *fakeEngine) {
		f.netName, f.netLabel, f.volumeLabel = "pentagi-flow-selftest", "selftest", "selftest"
	})
	cli := newTestClient(t, eng)

	err := CheckEngine(context.Background(), cli, string(goodImage()), testEgress())
	if err == nil || !strings.Contains(err.Error(), "read-only root filesystem") {
		t.Fatalf("CheckEngine = %v, want the failed read-only probe named", err)
	}
	if eng.countCalls("POST /containers/create") == 0 {
		t.Error("no probe ran: the engine was never asked to start a container")
	}
	if n := eng.countCalls("DELETE /networks/net1"); n != 1 {
		t.Errorf("flow network removals = %d, want 1 after a failed self-test", n)
	}
}

func TestCheckEngineRefusesAnUnpinnedImageBeforeTouchingTheEngine(t *testing.T) {
	eng := newFakeEngine()
	cli := newTestClient(t, eng)

	if err := CheckEngine(context.Background(), cli, "docker.io/instrumentisto/nmap:latest", testEgress()); !errors.Is(err, ErrBadImage) {
		t.Fatalf("CheckEngine = %v, want ErrBadImage", err)
	}
	if n := eng.countCalls(); n != 0 {
		t.Errorf("engine calls = %d, want 0: an unpinned image must be refused before any call", n)
	}
}

// The probes use up the deadline, so cleanup runs on an expired context. The flow network
// must still be removed, or the next start has to find it.
func TestCheckEngineRemovesTheFlowNetworkEvenAfterItsDeadlineExpires(t *testing.T) {
	eng := newFakeEngine()
	eng.update(func(f *fakeEngine) {
		f.netName, f.netLabel = "pentagi-flow-selftest", "selftest"
		f.hangLogs = true // the probe's output never ends, so the deadline expires
	})
	cli := newTestClient(t, eng)
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()

	if err := CheckEngine(ctx, cli, string(goodImage()), testEgress()); err == nil {
		t.Fatal("CheckEngine after its deadline expired = nil, want a refusal")
	}
	if n := eng.countCalls("DELETE /networks/net1"); n != 1 {
		t.Errorf("flow network removals = %d, want 1 after the deadline expired", n)
	}
}
