package sandbox

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/moby/moby/client"
)

// frame writes one multiplexed stream frame, the format the Engine uses for a
// container without a TTY: an 8-byte header (stream type, three zero bytes, then the
// big-endian payload length) followed by the payload. Stream 1 is stdout, 2 is stderr.
func frame(w io.Writer, stream byte, data string) {
	hdr := []byte{stream, 0, 0, 0, 0, 0, 0, 0}
	binary.BigEndian.PutUint32(hdr[4:], uint32(len(data)))
	_, _ = w.Write(hdr)
	_, _ = io.WriteString(w, data)
}

// refuse answers a request the way the Engine does when it refuses one: a 500 with a
// message in the body.
func refuse(w http.ResponseWriter) {
	w.WriteHeader(http.StatusInternalServerError)
	_, _ = io.WriteString(w, `{"message":"daemon refused"}`)
}

// fakeEngine stands in for the Docker Engine API on loopback. It records every call
// with its query string, so tests can check the parameters the driver sends, and it
// answers the few endpoints the driver uses. No daemon is used. The gateway's endpoints
// are in gateway_test.go.
type fakeEngine struct {
	t *testing.T

	mu          sync.Mutex
	calls       []string // "METHOD path?query", in order, without the API version prefix
	createBody  []byte   // body of the tool container create request
	networkBody []byte   // body of the network create request

	// The daemon as the fake reports it on info.
	serverVersion string
	noSeccomp     bool

	// The flow network as the fake reports it on inspect. Tests change these to simulate
	// a network that is not the one the driver created.
	netID, netName, netDriver, netLabel string
	// bridgeGateway is the gateway address the fake's flow bridge reports. Empty means none.
	bridgeGateway string
	// waitStatus is the exit status the fake reports for a container that runs a command.
	waitStatus int

	hangLogs       bool // send one frame of output, then keep the log stream open
	removeFails    bool // refuse the container removal
	createWarnings bool // the daemon reports that it ignored a setting

	listFails    bool // refuse the listing of labelled containers
	orphan1Fails bool // refuse the removal of the first labelled container

	// The egress gateway, as the fake reports it. See gateway_test.go.
	gatewayCreateBody []byte // body of the gateway create request
	gatewayExecBody   []byte // body of the last command run in the gateway
	gatewayHealth     string // health the fake reports for the gateway
	gatewayNoHealth   bool   // the gateway's image has no health check
	gatewayExit       int    // exit code the fake reports for a command run in the gateway
}

var apiVersion = regexp.MustCompile(`^/v[0-9.]+`)

func newFakeEngine() *fakeEngine {
	return &fakeEngine{
		serverVersion: "29.0.0",
		netID:         "net1",
		netName:       "pentagi-flow-7",
		netDriver:     "bridge",
		netLabel:      "7",
		bridgeGateway: "172.20.0.1",
		waitStatus:    3,
		gatewayHealth: "healthy",
	}
}

// update changes the fake's state under its lock.
func (f *fakeEngine) update(change func(*fakeEngine)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	change(f)
}

// countCalls counts recorded calls that contain every part. With no parts it counts all.
func (f *fakeEngine) countCalls(parts ...string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, c := range f.calls {
		all := true
		for _, p := range parts {
			if !strings.Contains(c, p) {
				all = false
				break
			}
		}
		if all {
			n++
		}
	}
	return n
}

// bodies returns the recorded create bodies, under the lock.
func (f *fakeEngine) bodies() (create, network []byte) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.createBody, f.networkBody
}

func (f *fakeEngine) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	path := apiVersion.ReplaceAllString(r.URL.Path, "")
	call := r.Method + " " + path
	if r.URL.RawQuery != "" {
		call += "?" + r.URL.RawQuery
	}
	body, _ := io.ReadAll(r.Body)
	f.mu.Lock()
	f.calls = append(f.calls, call)
	hang, removeFails, createWarnings := f.hangLogs, f.removeFails, f.createWarnings
	serverVersion, noSeccomp := f.serverVersion, f.noSeccomp
	netID, netName, netDriver, netLabel := f.netID, f.netName, f.netDriver, f.netLabel
	bridgeGateway, waitStatus := f.bridgeGateway, f.waitStatus
	f.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")

	if f.serveGateway(w, r, path, body) {
		return
	}
	switch {
	case path == "/_ping":
		w.Header().Set("Api-Version", "1.57")
		w.WriteHeader(http.StatusOK)
	case r.Method == http.MethodGet && path == "/info":
		security := []string{"name=seccomp,profile=builtin"}
		if noSeccomp {
			security = []string{"name=apparmor"}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"ServerVersion":   serverVersion,
			"SecurityOptions": security,
		})
	case r.Method == http.MethodPost && path == "/networks/create":
		f.update(func(f *fakeEngine) { f.networkBody = body })
		_, _ = io.WriteString(w, `{"Id":"net1"}`)
	case r.Method == http.MethodGet && path == "/networks/net1":
		ipam := []map[string]string{}
		if bridgeGateway != "" {
			ipam = append(ipam, map[string]string{"Subnet": "172.20.0.0/16", "Gateway": bridgeGateway})
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"Id":     netID,
			"Name":   netName,
			"Driver": netDriver,
			"Labels": map[string]string{flowLabel: netLabel},
			"IPAM":   map[string]any{"Config": ipam},
		})
	case r.Method == http.MethodDelete && path == "/networks/net1":
		w.WriteHeader(http.StatusNoContent)
	case r.Method == http.MethodPost && path == "/containers/create":
		f.update(func(f *fakeEngine) { f.createBody = body })
		if createWarnings {
			_, _ = io.WriteString(w, `{"Id":"c1","Warnings":["pids limit ignored"]}`)
			return
		}
		_, _ = io.WriteString(w, `{"Id":"c1"}`)
	case r.Method == http.MethodPost && path == "/containers/c1/start":
		w.WriteHeader(http.StatusNoContent)
	case r.Method == http.MethodGet && path == "/containers/c1/logs":
		w.WriteHeader(http.StatusOK)
		if hang {
			// A real daemon sends the headers at once, then the frames it has, then
			// keeps the stream open until the container stops.
			frame(w, 1, "partial\n")
			if fl, ok := w.(http.Flusher); ok {
				fl.Flush()
			}
			<-r.Context().Done()
			return
		}
		frame(w, 1, "hello\n")
		frame(w, 2, "oops\n")
	case r.Method == http.MethodPost && path == "/containers/c1/wait":
		_, _ = fmt.Fprintf(w, `{"StatusCode":%d}`, waitStatus)
	case r.Method == http.MethodDelete && path == "/containers/c1":
		if removeFails {
			refuse(w)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	// Labelled resources left behind by an earlier backend, for the reaper.
	case r.Method == http.MethodGet && path == "/containers/json":
		f.mu.Lock()
		fail := f.listFails
		f.mu.Unlock()
		if fail {
			refuse(w)
			return
		}
		_, _ = io.WriteString(w, `[{"Id":"orphan1"},{"Id":"orphan2"}]`)
	case r.Method == http.MethodDelete && path == "/containers/orphan1":
		f.mu.Lock()
		fail := f.orphan1Fails
		f.mu.Unlock()
		if fail {
			refuse(w)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	case r.Method == http.MethodDelete && path == "/containers/orphan2":
		w.WriteHeader(http.StatusNoContent)
	case r.Method == http.MethodGet && path == "/networks":
		_, _ = io.WriteString(w, `[{"Id":"net9","Name":"pentagi-flow-9"}]`)
	case r.Method == http.MethodDelete && path == "/networks/net9":
		w.WriteHeader(http.StatusNoContent)
	default:
		w.WriteHeader(http.StatusNotFound)
		f.t.Errorf("unexpected request %s %s", r.Method, path)
	}
}

// newTestClient points a real Docker client at the fake engine.
func newTestClient(t *testing.T, eng *fakeEngine) *client.Client {
	t.Helper()
	eng.t = t
	srv := httptest.NewServer(eng)
	t.Cleanup(srv.Close)
	addr := srv.Listener.Addr().(*net.TCPAddr)
	cli, err := client.New(client.WithHost("tcp://"+addr.String()), client.WithHTTPClient(srv.Client()))
	if err != nil {
		t.Fatal(err)
	}
	return cli
}

func flowSpec(t *testing.T, image ImageRef) ContainerSpec {
	t.Helper()
	spec, err := NewContainerSpec(image, "pentagi-flow-7")
	if err != nil {
		t.Fatal(err)
	}
	return spec
}

func openForTest(t *testing.T, eng *fakeEngine) *DockerSandbox {
	t.Helper()
	cli := newTestClient(t, eng)
	d, err := OpenFlow(context.Background(), cli, "7", flowSpec(t, goodImage()), mustAllowlist(t, goodImage()), testEgress())
	if err != nil {
		t.Fatalf("OpenFlow = %v", err)
	}
	return d
}

// createRequest is the part of the container create body the tests check. The Engine
// takes the container config at the top level of the body, next to HostConfig.
type createRequest struct {
	Image      string
	User       string
	Entrypoint []string
	Cmd        []string
	Labels     map[string]string
	HostConfig struct {
		Privileged     bool
		ReadonlyRootfs bool
		CapDrop        []string
		SecurityOpt    []string
		Binds          []string
		Mounts         []json.RawMessage
		NetworkMode    string
		Memory         int64
		MemorySwap     int64
		NanoCpus       int64
		PidsLimit      *int64
		LogConfig      struct {
			Type   string
			Config map[string]string
		}
	}
}

func TestOpenFlowCreatesALabelledNetworkAndRefusesUnlistedImages(t *testing.T) {
	eng := newFakeEngine()
	cli := newTestClient(t, eng)
	ctx := context.Background()

	d, err := OpenFlow(ctx, cli, "7", flowSpec(t, goodImage()), mustAllowlist(t, goodImage()), testEgress())
	if err != nil {
		t.Fatalf("OpenFlow = %v", err)
	}
	if d.spec.Network != "pentagi-flow-7" || d.networkID != "net1" {
		t.Fatalf("network = %q (%q), want pentagi-flow-7 (net1)", d.spec.Network, d.networkID)
	}
	_, networkBody := eng.bodies()
	var net struct {
		Name     string
		Driver   string
		Internal bool
		Labels   map[string]string
	}
	if err := json.Unmarshal(networkBody, &net); err != nil {
		t.Fatal(err)
	}
	if net.Name != "pentagi-flow-7" || net.Driver != "bridge" || net.Labels["pentagi.flow"] != "7" {
		t.Fatalf("network create = %+v, want a pentagi-flow-7 bridge labelled with the flow", net)
	}
	// Tools never attach to this network. Its egress is the gateway's to filter, so it
	// must not be internal: an internal bridge would cut the gateway off from its own
	// egress route.
	if net.Internal {
		t.Error("the flow network is internal; the gateway needs its route out")
	}

	other := ImageRef("docker.io/evil/tool@sha256:" + strings.Repeat("b", 64))
	if _, err := OpenFlow(ctx, cli, "8", flowSpec(t, other), mustAllowlist(t, goodImage()), testEgress()); !errors.Is(err, ErrImageNotAllowed) {
		t.Fatalf("unlisted image: OpenFlow = %v, want ErrImageNotAllowed", err)
	}
	if n := eng.countCalls("POST /networks/create"); n != 1 {
		t.Fatalf("network creates = %d, want 1: a refused image must not create a network", n)
	}
}

func TestOpenFlowRefusesADaemonThatCannotIsolate(t *testing.T) {
	for name, change := range map[string]func(*fakeEngine){
		"engine older than 28":      func(f *fakeEngine) { f.serverVersion = "27.5.1" },
		"engine version unreadable": func(f *fakeEngine) { f.serverVersion = "not-a-version" },
		"seccomp disabled":          func(f *fakeEngine) { f.noSeccomp = true },
	} {
		t.Run(name, func(t *testing.T) {
			eng := newFakeEngine()
			eng.update(change)
			cli := newTestClient(t, eng)
			_, err := OpenFlow(context.Background(), cli, "7", flowSpec(t, goodImage()), mustAllowlist(t, goodImage()), testEgress())
			if !errors.Is(err, ErrRuntimeNotHardened) {
				t.Fatalf("OpenFlow = %v, want ErrRuntimeNotHardened", err)
			}
			if eng.countCalls("POST /networks/create") != 0 {
				t.Error("a network was created on a daemon that cannot isolate it")
			}
		})
	}
}

func TestExecRunsAHardenedContainerAndStreamsOutput(t *testing.T) {
	eng := newFakeEngine()
	d := openForTest(t, eng)
	var got []chunk
	res, err := d.Exec(context.Background(), ExecRequest{
		Command:  "nmap -sV 10.0.0.5",
		OnOutput: recordChunks(&got),
	})
	if err != nil {
		t.Fatalf("Exec = %v", err)
	}
	if res.Stdout != "hello\n" || res.Stderr != "oops\n" || res.ExitCode != 3 || res.Truncated {
		t.Fatalf("result = %+v, want hello, oops, exit 3, not truncated", res)
	}
	if want := []chunk{{StreamStdout, "hello\n"}, {StreamStderr, "oops\n"}}; len(got) != 2 || got[0] != want[0] || got[1] != want[1] {
		t.Fatalf("streamed %v, want %v", got, want)
	}

	createBody, _ := eng.bodies()
	var req createRequest
	if err := json.Unmarshal(createBody, &req); err != nil {
		t.Fatal(err)
	}
	hc := req.HostConfig
	if !hc.ReadonlyRootfs || hc.Privileged || len(hc.Binds) != 0 || len(hc.Mounts) != 0 {
		t.Errorf("root filesystem or privilege: readonly=%v privileged=%v binds=%v mounts=%v", hc.ReadonlyRootfs, hc.Privileged, hc.Binds, hc.Mounts)
	}
	if !slices.Equal(hc.CapDrop, []string{"ALL"}) || !slices.Equal(hc.SecurityOpt, []string{"no-new-privileges:true"}) {
		t.Errorf("capabilities = %v, security options = %v; want ALL dropped and no-new-privileges", hc.CapDrop, hc.SecurityOpt)
	}
	// The tool shares the gateway's network namespace, so every packet it sends passes the
	// gateway's firewall. It is not attached to the flow network itself.
	if hc.NetworkMode != "container:gw1" || req.User != "65534:65534" || req.Labels["pentagi.flow"] != "7" {
		t.Errorf("network %q, user %q, labels %v; want the gateway's namespace, the default user and the flow label", hc.NetworkMode, req.User, req.Labels)
	}
	if hc.Memory != 1<<30 || hc.MemorySwap != 1<<30 || hc.NanoCpus != 2e9 || hc.PidsLimit == nil || *hc.PidsLimit != 256 {
		t.Errorf("limits: memory %d, swap %d, cpus %d, pids %v", hc.Memory, hc.MemorySwap, hc.NanoCpus, hc.PidsLimit)
	}
	if hc.LogConfig.Type != "json-file" || hc.LogConfig.Config["max-size"] != "1m" || hc.LogConfig.Config["max-file"] != "1" {
		t.Errorf("log config = %+v, want json-file capped at 1m with one file", hc.LogConfig)
	}
	// The command replaces the image's entrypoint, so an image that is itself a tool
	// cannot run with the command as its arguments.
	if !slices.Equal(req.Entrypoint, []string{"sh", "-c"}) || !slices.Equal(req.Cmd, []string{"nmap -sV 10.0.0.5"}) {
		t.Errorf("entrypoint %v, cmd %v; want sh -c with the command as one argument", req.Entrypoint, req.Cmd)
	}
	if eng.countCalls("GET /containers/c1/logs", "follow=1", "stdout=1", "stderr=1") != 1 {
		t.Error("logs must be followed with both streams")
	}
	if eng.countCalls("POST /containers/c1/wait", "condition=not-running") != 1 {
		t.Error("the exit status must be awaited with the not-running condition")
	}
	if eng.countCalls("DELETE /containers/c1", "force=1") != 1 {
		t.Error("the container must be removed with force after the run")
	}
}

func TestExecRemovesAContainerTheRuntimeOnlyPartlyApplied(t *testing.T) {
	eng := newFakeEngine()
	eng.update(func(f *fakeEngine) { f.createWarnings = true })
	d := openForTest(t, eng)
	_, err := d.Exec(context.Background(), ExecRequest{Command: "id"})
	if !errors.Is(err, ErrSettingsIgnored) {
		t.Fatalf("Exec = %v, want ErrSettingsIgnored", err)
	}
	if eng.countCalls("POST /containers/c1/start") != 0 {
		t.Error("a container whose settings were ignored must not start")
	}
	if eng.countCalls("DELETE /containers/c1", "force=1") != 1 {
		t.Error("the container the runtime only partly configured must be removed")
	}
}

func TestExecTimeoutReturnsPartialOutputAndRemovesTheContainer(t *testing.T) {
	eng := newFakeEngine()
	eng.update(func(f *fakeEngine) { f.hangLogs = true })
	d := openForTest(t, eng)
	res, err := d.Exec(context.Background(), ExecRequest{Command: "sleep 100", Timeout: 300 * time.Millisecond})
	if !errors.Is(err, ErrTimeout) {
		t.Fatalf("Exec = %v, want ErrTimeout", err)
	}
	if res.Stdout != "partial\n" {
		t.Errorf("stdout = %q, want the output produced before the timeout", res.Stdout)
	}
	if eng.countCalls("DELETE /containers/c1", "force=1") != 1 {
		t.Error("a timed-out container must be removed with force, which stops it")
	}
}

func TestExecReportsARemovalFailureEvenAfterATimeout(t *testing.T) {
	eng := newFakeEngine()
	eng.update(func(f *fakeEngine) { f.hangLogs, f.removeFails = true, true })
	d := openForTest(t, eng)
	_, err := d.Exec(context.Background(), ExecRequest{Command: "sleep 100", Timeout: 300 * time.Millisecond})
	if !errors.Is(err, ErrTimeout) || !strings.Contains(err.Error(), "remove container") {
		t.Fatalf("Exec = %v, want ErrTimeout and the removal failure both reported", err)
	}
}

func TestExecRefusesWhenTheFlowNetworkChanged(t *testing.T) {
	for name, change := range map[string]func(*fakeEngine){
		"id":     func(f *fakeEngine) { f.netID = "net2" },
		"name":   func(f *fakeEngine) { f.netName = "pentagi-flow-8" },
		"driver": func(f *fakeEngine) { f.netDriver = "overlay" },
		"label":  func(f *fakeEngine) { f.netLabel = "someone-else" },
	} {
		t.Run(name, func(t *testing.T) {
			eng := newFakeEngine()
			d := openForTest(t, eng)
			eng.update(change)
			_, err := d.Exec(context.Background(), ExecRequest{Command: "id"})
			if !errors.Is(err, ErrNetworkMismatch) {
				t.Fatalf("Exec = %v, want ErrNetworkMismatch", err)
			}
			if eng.countCalls("POST /containers/create") != 1 {
				// Only the gateway was created when the flow opened. A tool must not be.
				t.Error("a tool container was created on a network the driver did not make")
			}
		})
	}
}

func TestExecRejectsAnEmptyCommandBeforeAnyCall(t *testing.T) {
	eng := newFakeEngine()
	d := openForTest(t, eng)
	if _, err := d.Exec(context.Background(), ExecRequest{Command: " "}); !errors.Is(err, ErrEmptyCommand) {
		t.Fatalf("Exec = %v, want ErrEmptyCommand", err)
	}
	if eng.countCalls("POST /containers/c1/start") != 0 {
		t.Error("a tool container was started for an empty command")
	}
}

func TestNewEngineClientNeedsItsCertificates(t *testing.T) {
	if _, err := NewEngineClient("tcp://docker:2376", t.TempDir()); err == nil {
		t.Fatal("NewEngineClient with no certificates = nil error, want one")
	}
}

func TestReapRemovesEveryLabelledContainerAndNetwork(t *testing.T) {
	eng := newFakeEngine()
	cli := newTestClient(t, eng)
	if err := ReapFlowResources(context.Background(), cli); err != nil {
		t.Fatalf("ReapFlowResources = %v", err)
	}
	if eng.countCalls("GET /containers/json", "all=1", "pentagi.flow") != 1 {
		t.Error("containers must be listed, stopped ones included, filtered by the flow label")
	}
	if eng.countCalls("DELETE /containers/orphan1", "force=1") != 1 || eng.countCalls("DELETE /containers/orphan2", "force=1") != 1 {
		t.Error("every labelled container must be removed with force")
	}
	if eng.countCalls("GET /networks", "pentagi.flow") != 1 || eng.countCalls("DELETE /networks/net9") != 1 {
		t.Error("every labelled network must be listed and removed")
	}
}

func TestReapReportsEveryFailureAndStillRemovesTheRest(t *testing.T) {
	eng := newFakeEngine()
	eng.update(func(f *fakeEngine) { f.orphan1Fails = true })
	cli := newTestClient(t, eng)
	err := ReapFlowResources(context.Background(), cli)
	if err == nil || !strings.Contains(err.Error(), "orphan1") {
		t.Fatalf("ReapFlowResources = %v, want the failing container named", err)
	}
	if eng.countCalls("DELETE /containers/orphan2") != 1 || eng.countCalls("DELETE /networks/net9") != 1 {
		t.Error("one failure must not stop the rest of the cleanup")
	}
}

func TestReapFailsClosedWhenListingFails(t *testing.T) {
	eng := newFakeEngine()
	eng.update(func(f *fakeEngine) { f.listFails = true })
	cli := newTestClient(t, eng)
	if err := ReapFlowResources(context.Background(), cli); err == nil {
		t.Fatal("ReapFlowResources = nil, want an error when the listing fails")
	}
	if eng.countCalls("DELETE") != 0 {
		t.Error("nothing may be removed when the listing failed")
	}
}

func TestFileIsNotYetSupported(t *testing.T) {
	eng := newFakeEngine()
	d := openForTest(t, eng)
	if _, err := d.File(context.Background(), FileRequest{Op: FileRead, Path: "x"}); !errors.Is(err, ErrFileNotSupported) {
		t.Fatalf("File = %v, want ErrFileNotSupported", err)
	}
}

func TestHoldbackNeverEmitsAPartialCharacter(t *testing.T) {
	var out []string
	h := &holdback{emit: func(s string) { out = append(out, s) }}
	// The euro sign is e2 82 ac. The first chunk ends inside it, the second finishes it.
	_, _ = h.Write([]byte("a\xe2\x82"))
	_, _ = h.Write([]byte("\xac"))
	h.flush()
	joined := strings.Join(out, "")
	if joined != "a€" {
		t.Fatalf("emitted %q, want a€", joined)
	}
	for _, s := range out {
		if !utf8.ValidString(s) {
			t.Fatalf("emitted invalid UTF-8 %q", s)
		}
	}
}

func TestHoldbackFlushesAnIncompleteTailAtTheEnd(t *testing.T) {
	var out []string
	h := &holdback{emit: func(s string) { out = append(out, s) }}
	_, _ = h.Write([]byte("x\xe2"))
	h.flush()
	if strings.Join(out, "") != "x\xe2" {
		t.Fatalf("emitted %q, want the raw tail after the final flush", out)
	}
}
