package sandbox

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
)

// The work volume holds a flow's files across its commands. It is a tmpfs, so it cannot
// outgrow its cap or fill the host's disk, and the tool user owns it.
func TestOpenFlowCreatesAWorkVolumeCappedAndOwnedByTheToolUser(t *testing.T) {
	eng := newFakeEngine()
	openForTest(t, eng)
	var req struct {
		Name       string
		Driver     string
		DriverOpts map[string]string
		Labels     map[string]string
	}
	if err := json.Unmarshal(eng.volumeCreate(), &req); err != nil {
		t.Fatal(err)
	}
	if req.Name != flowVolumeName || req.Driver != "local" || req.Labels[flowLabel] != "7" {
		t.Fatalf("volume create = %+v, want %s on the local driver labelled with the flow", req, flowVolumeName)
	}
	if req.DriverOpts["type"] != "tmpfs" || req.DriverOpts["device"] != "tmpfs" {
		t.Errorf("driver options %v; want a tmpfs", req.DriverOpts)
	}
	for _, want := range []string{"size=67108864", "uid=65534", "gid=65534", "mode=0700"} {
		if !strings.Contains(req.DriverOpts["o"], want) {
			t.Errorf("mount options %q lack %q", req.DriverOpts["o"], want)
		}
	}
}

// The gateway is the one container that lives as long as the flow, so it holds the volume.
func TestTheGatewayHoldsTheWorkVolumeAtWork(t *testing.T) {
	eng := newFakeEngine()
	openForTest(t, eng)
	create, _ := eng.gatewayBodies()
	var req struct {
		HostConfig struct {
			Mounts []struct{ Type, Source, Target string }
		}
	}
	if err := json.Unmarshal(create, &req); err != nil {
		t.Fatal(err)
	}
	want := []struct{ Type, Source, Target string }{{"volume", flowVolumeName, "/work"}}
	if !slices.Equal(req.HostConfig.Mounts, want) {
		t.Fatalf("gateway mounts = %+v, want the work volume at /work", req.HostConfig.Mounts)
	}
}

// Each command container inherits the gateway's mounts, so files persist across commands
// without any command mounting anything itself. A command starts in /work.
func TestEveryToolSharesTheWorkVolumeFromTheGateway(t *testing.T) {
	eng := newFakeEngine()
	d := openForTest(t, eng)
	if _, err := d.Exec(context.Background(), ExecRequest{Command: "id"}); err != nil {
		t.Fatal(err)
	}
	createBody, _ := eng.bodies()
	var req struct {
		WorkingDir string
		HostConfig struct {
			VolumesFrom []string
			Mounts      []json.RawMessage
		}
	}
	if err := json.Unmarshal(createBody, &req); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(req.HostConfig.VolumesFrom, []string{"gw1:rw"}) || len(req.HostConfig.Mounts) != 0 {
		t.Errorf("volumes-from %v, mounts %v; want the gateway's volumes and none of its own", req.HostConfig.VolumesFrom, req.HostConfig.Mounts)
	}
	if req.WorkingDir != "/work" {
		t.Errorf("working directory %q, want /work", req.WorkingDir)
	}
}

// A volume another flow owns is not ours to use or remove. The flow is refused, and the
// network it made is removed.
func TestOpenFlowRefusesAWorkVolumeAnotherFlowOwns(t *testing.T) {
	eng := newFakeEngine()
	eng.update(func(f *fakeEngine) { f.volumeLabel = "someone-else" })
	_, err := openWith(t, eng, testEgress())
	if !errors.Is(err, ErrVolumeMismatch) {
		t.Fatalf("OpenFlow = %v, want ErrVolumeMismatch", err)
	}
	if eng.countCalls("POST /containers/create") != 0 {
		t.Error("a gateway was started on a volume the driver did not make")
	}
	if eng.countCalls("DELETE /volumes/") != 0 {
		t.Error("a volume owned by another flow was removed")
	}
	if eng.countCalls("DELETE /networks/net1") != 1 {
		t.Error("the flow network must be removed")
	}
}

// Close removes the gateway first, then the volume it held, so the volume is never removed
// while a container still uses it.
func TestCloseRemovesTheWorkVolumeAfterTheGateway(t *testing.T) {
	eng := newFakeEngine()
	d := openForTest(t, eng)
	if err := d.Close(context.Background()); err != nil {
		t.Fatalf("Close = %v", err)
	}
	gateway := eng.callIndex("DELETE /containers/gw1")
	volume := eng.callIndex("DELETE /volumes/" + flowVolumeName)
	if gateway < 0 || volume < 0 || volume < gateway {
		t.Fatalf("gateway removed at %d, volume at %d; want the gateway first and the volume removed", gateway, volume)
	}
}

func TestReapRemovesLabelledVolumesToo(t *testing.T) {
	eng := newFakeEngine()
	cli := newTestClient(t, eng)
	if err := ReapFlowResources(context.Background(), cli); err != nil {
		t.Fatalf("ReapFlowResources = %v", err)
	}
	if eng.countCalls("GET /volumes", "pentagi.flow") != 1 {
		t.Error("volumes must be listed, filtered by the flow label")
	}
	if eng.countCalls("DELETE /volumes/orphan-vol") != 1 {
		t.Error("a labelled volume left by an earlier backend must be removed")
	}
}

// A command may start in a directory under /work, and only there.
func TestExecRunsInADirectoryOfTheWorkVolume(t *testing.T) {
	eng := newFakeEngine()
	d := openForTest(t, eng)
	if _, err := d.Exec(context.Background(), ExecRequest{Command: "ls", Cwd: "notes/day1"}); err != nil {
		t.Fatal(err)
	}
	createBody, _ := eng.bodies()
	var req struct{ WorkingDir string }
	if err := json.Unmarshal(createBody, &req); err != nil {
		t.Fatal(err)
	}
	if req.WorkingDir != "/work/notes/day1" {
		t.Fatalf("working directory %q, want /work/notes/day1", req.WorkingDir)
	}
}

func TestExecRefusesAWorkingDirectoryOutsideTheWorkVolume(t *testing.T) {
	for _, bad := range []string{"../etc", "/etc", `notes\x`} {
		eng := newFakeEngine()
		d := openForTest(t, eng)
		_, err := d.Exec(context.Background(), ExecRequest{Command: "ls", Cwd: bad})
		if !errors.Is(err, ErrBadPath) {
			t.Errorf("Cwd %q: Exec = %v, want ErrBadPath", bad, err)
		}
		if eng.countCalls("POST /containers/create") != 1 {
			t.Errorf("Cwd %q: a tool container was created for a refused directory", bad)
		}
	}
}
