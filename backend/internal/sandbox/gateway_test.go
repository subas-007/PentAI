package sandbox

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"pentagi/backend/internal/scope"
)

// gatewayImage is a content ID in the shape the engine reports, for the fake gateway.
var gatewayImage = "sha256:" + strings.Repeat("ab", 32)

// testEgress is the egress policy most tests use: the gateway, with nothing allowed yet.
func testEgress() Egress {
	return Egress{GatewayImage: gatewayImage}
}

// openWith opens the test flow with a given egress policy.
func openWith(t *testing.T, eng *fakeEngine, egress Egress) (*DockerSandbox, error) {
	t.Helper()
	cli := newTestClient(t, eng)
	return OpenFlow(context.Background(), cli, "7", flowSpec(t, goodImage()), mustAllowlist(t, goodImage()), egress)
}

// isGatewayCreate reports whether a container create body is the egress gateway's: only
// the gateway is given the EGRESS_DENY list.
func isGatewayCreate(body []byte) bool {
	var req struct{ Env []string }
	if json.Unmarshal(body, &req) != nil {
		return false
	}
	return slices.ContainsFunc(req.Env, func(e string) bool { return strings.HasPrefix(e, "EGRESS_DENY=") })
}

// health is the gateway's health as the engine reports it: null when its image has no
// health check. It is called with the fake's lock held.
func (f *fakeEngine) health() any {
	if f.gatewayNoHealth {
		return nil
	}
	return map[string]string{"Status": f.gatewayHealth}
}

// gatewayBodies returns the recorded gateway create body and the last command run in it.
func (f *fakeEngine) gatewayBodies() (create, exec []byte) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.gatewayCreateBody, f.gatewayExecBody
}

// serveGateway answers the requests for the gateway (gw1) and its command (ex1). It
// reports whether it answered. The health and exit code come from the fake's state.
func (f *fakeEngine) serveGateway(w http.ResponseWriter, r *http.Request, path string, body []byte) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	switch {
	case r.Method == http.MethodPost && path == "/containers/create" && isGatewayCreate(body):
		f.gatewayCreateBody = body
		_, _ = io.WriteString(w, `{"Id":"gw1"}`)
	case r.Method == http.MethodPost && path == "/containers/gw1/start":
		w.WriteHeader(http.StatusNoContent)
	case r.Method == http.MethodGet && path == "/containers/gw1/json":
		_ = json.NewEncoder(w).Encode(map[string]any{
			"Id":     "gw1",
			"State":  map[string]any{"Status": "running", "Running": true, "Health": f.health()},
			"Config": map[string]any{"Labels": map[string]string{flowLabel: "7"}},
		})
	case r.Method == http.MethodDelete && path == "/containers/gw1":
		w.WriteHeader(http.StatusNoContent)
	case r.Method == http.MethodPost && path == "/containers/gw1/exec":
		f.gatewayExecBody = body
		_, _ = io.WriteString(w, `{"Id":"ex1"}`)
	case r.Method == http.MethodPost && path == "/exec/ex1/start":
		w.WriteHeader(http.StatusOK)
	case r.Method == http.MethodGet && path == "/exec/ex1/json":
		_ = json.NewEncoder(w).Encode(map[string]any{"ID": "ex1", "Running": false, "ExitCode": f.gatewayExit})
	default:
		return false
	}
	return true
}

// fixedResolver answers from a map a test may change, to simulate a name that moves.
type fixedResolver struct {
	answers map[string][]netip.Addr
}

func (r *fixedResolver) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	return r.answers[host], nil
}

// pinnedHost pins name to its current answers, as the backend does when a flow opens.
func pinnedHost(t *testing.T, r scope.Resolver, name string) scope.Pinned {
	t.Helper()
	s, err := scope.Parse([]string{name, "10.0.0.0/24"})
	if err != nil {
		t.Fatal(err)
	}
	pinned, err := s.PinHost(context.Background(), name, r)
	if err != nil {
		t.Fatal(err)
	}
	return pinned
}

func TestOpenFlowStartsTheGatewayWithItsRulesBeforeAnyToolCanRun(t *testing.T) {
	eng := newFakeEngine()
	resolver := &fixedResolver{answers: map[string][]netip.Addr{"app.example.com": {netip.MustParseAddr("10.0.0.7")}}}
	d, err := openWith(t, eng, Egress{
		GatewayImage: gatewayImage,
		Allow:        []netip.Prefix{netip.MustParsePrefix("10.0.0.5/32")},
		ControlPlane: []netip.Prefix{netip.MustParsePrefix("172.20.0.0/16")},
		Pins:         []scope.Pinned{pinnedHost(t, resolver, "app.example.com")},
		Resolver:     resolver,
	})
	if err != nil {
		t.Fatalf("OpenFlow = %v", err)
	}
	if d.gatewayID != "gw1" {
		t.Fatalf("gateway = %q, want gw1", d.gatewayID)
	}
	create, _ := eng.gatewayBodies()
	var req struct {
		Image      string
		Env        []string
		Labels     map[string]string
		HostConfig struct {
			NetworkMode    string
			ReadonlyRootfs bool
			CapAdd         []string
			CapDrop        []string
			SecurityOpt    []string
		}
	}
	if err := json.Unmarshal(create, &req); err != nil {
		t.Fatal(err)
	}
	if req.Image != gatewayImage {
		t.Errorf("gateway image = %q, want %q", req.Image, gatewayImage)
	}
	for _, want := range []string{"EGRESS_ALLOW=10.0.0.5/32,10.0.0.7/32", "EGRESS_DENY=172.20.0.0/16,172.20.0.1/32"} {
		if !slices.Contains(req.Env, want) {
			t.Errorf("gateway env %v lacks %q: the allowances and the control plane must reach the rules", req.Env, want)
		}
	}
	hc := req.HostConfig
	// The client sends capabilities in their CAP_ form, which the engine reads the same way.
	if hc.NetworkMode != "net1" || !hc.ReadonlyRootfs || !slices.Equal(hc.CapDrop, []string{"ALL"}) || !slices.Equal(hc.CapAdd, []string{"CAP_NET_ADMIN"}) {
		t.Errorf("gateway host config = %+v; want the flow network, a read-only root, all capabilities dropped and NET_ADMIN added", hc)
	}
	if !slices.Equal(hc.SecurityOpt, []string{"no-new-privileges:true"}) || req.Labels["pentagi.flow"] != "7" {
		t.Errorf("gateway security %v, labels %v; want no-new-privileges and the flow label", hc.SecurityOpt, req.Labels)
	}
	if eng.countCalls("POST /containers/gw1/start") != 1 {
		t.Error("the gateway must be started")
	}
}

func TestOpenFlowRefusesAGatewayThatNeverLoadsItsRules(t *testing.T) {
	eng := newFakeEngine()
	eng.update(func(f *fakeEngine) { f.gatewayHealth = "unhealthy" })
	_, err := openWith(t, eng, testEgress())
	if !errors.Is(err, ErrGatewayNotReady) {
		t.Fatalf("OpenFlow = %v, want ErrGatewayNotReady", err)
	}
	if eng.countCalls("DELETE /containers/gw1", "force=1") != 1 || eng.countCalls("DELETE /networks/net1") != 1 {
		t.Error("a flow that failed to open must remove its gateway and its network")
	}
}

func TestOpenFlowRefusesAnAllowanceOnTheControlPlaneAndRemovesWhatItBuilt(t *testing.T) {
	eng := newFakeEngine()
	_, err := openWith(t, eng, Egress{
		GatewayImage: gatewayImage,
		Allow:        []netip.Prefix{netip.MustParsePrefix("172.20.0.5/32")},
		ControlPlane: []netip.Prefix{netip.MustParsePrefix("172.20.0.0/16")},
	})
	if !errors.Is(err, ErrEgressControlPlane) {
		t.Fatalf("OpenFlow = %v, want ErrEgressControlPlane", err)
	}
	if eng.countCalls("POST /containers/create") != 0 {
		t.Error("a refused allowance must not start a gateway")
	}
	if eng.countCalls("DELETE /containers/gw1") != 0 {
		t.Error("a gateway that never started must not be removed as if it had")
	}
	if eng.countCalls("DELETE /networks/net1") != 1 {
		t.Error("the flow network must be removed when its allowance is refused")
	}
}

func TestOpenFlowRefusesAGatewayImageThatIsNotAContentID(t *testing.T) {
	for _, bad := range []string{"pentagi-egress-gateway:local", "nginx:latest", "sha256:abc"} {
		eng := newFakeEngine()
		_, err := openWith(t, eng, Egress{GatewayImage: bad})
		if !errors.Is(err, ErrBadGatewayImage) {
			t.Errorf("gateway image %q: OpenFlow = %v, want ErrBadGatewayImage", bad, err)
		}
		if eng.countCalls("POST /networks/create") != 0 {
			t.Errorf("gateway image %q created a network", bad)
		}
	}
}

func TestOpenFlowRefusesPinnedNamesWithoutAResolverToCheckThemWith(t *testing.T) {
	resolver := &fixedResolver{answers: map[string][]netip.Addr{"app.example.com": {netip.MustParseAddr("10.0.0.7")}}}
	eng := newFakeEngine()
	_, err := openWith(t, eng, Egress{GatewayImage: gatewayImage, Pins: []scope.Pinned{pinnedHost(t, resolver, "app.example.com")}})
	if !errors.Is(err, ErrNoResolver) {
		t.Fatalf("OpenFlow = %v, want ErrNoResolver", err)
	}
}

func TestExecRefusesWhenTheGatewayStopsBeingHealthy(t *testing.T) {
	eng := newFakeEngine()
	d := openForTest(t, eng)
	eng.update(func(f *fakeEngine) { f.gatewayHealth = "unhealthy" })
	_, err := d.Exec(context.Background(), ExecRequest{Command: "id"})
	if !errors.Is(err, ErrGatewayNotReady) {
		t.Fatalf("Exec = %v, want ErrGatewayNotReady", err)
	}
	if eng.countCalls("POST /containers/create") != 1 {
		t.Error("a tool container was created while the gateway was not healthy")
	}
}

func TestExecRefusesWhenAPinnedNameMovedAfterItWasChecked(t *testing.T) {
	resolver := &fixedResolver{answers: map[string][]netip.Addr{"app.example.com": {netip.MustParseAddr("10.0.0.7")}}}
	eng := newFakeEngine()
	d, err := openWith(t, eng, Egress{
		GatewayImage: gatewayImage,
		Pins:         []scope.Pinned{pinnedHost(t, resolver, "app.example.com")},
		Resolver:     resolver,
	})
	if err != nil {
		t.Fatalf("OpenFlow = %v", err)
	}
	// The name now resolves to an address inside the scope but never checked, which is
	// what DNS rebinding looks like from here.
	resolver.answers["app.example.com"] = []netip.Addr{netip.MustParseAddr("10.0.0.9")}
	_, err = d.Exec(context.Background(), ExecRequest{Command: "id"})
	if !errors.Is(err, ErrDrift) {
		t.Fatalf("Exec = %v, want ErrDrift", err)
	}
	if eng.countCalls("POST /containers/create") != 1 {
		t.Error("a tool container was created after the pinned name drifted")
	}
}

func TestAllowAddsAnUnreservedPrefixToTheRunningGateway(t *testing.T) {
	for _, tc := range []struct {
		prefix, set string
	}{
		{"203.0.113.7/32", "allow4"},
		{"2001:db8::7/128", "allow6"},
	} {
		t.Run(tc.prefix, func(t *testing.T) {
			eng := newFakeEngine()
			d := openForTest(t, eng)
			if err := d.Allow(context.Background(), netip.MustParsePrefix(tc.prefix)); err != nil {
				t.Fatalf("Allow = %v", err)
			}
			_, exec := eng.gatewayBodies()
			var req struct{ Cmd []string }
			if err := json.Unmarshal(exec, &req); err != nil {
				t.Fatal(err)
			}
			want := []string{"nft", "add", "element", "inet", "egress", tc.set, "{ " + tc.prefix + " }"}
			if !slices.Equal(req.Cmd, want) {
				t.Fatalf("gateway command = %q, want %q: the prefix goes in as one argument, never through a shell", req.Cmd, want)
			}
		})
	}
}

func TestAllowRefusesTheControlPlaneAndRunsNothing(t *testing.T) {
	eng := newFakeEngine()
	d, err := openWith(t, eng, Egress{
		GatewayImage: gatewayImage,
		ControlPlane: []netip.Prefix{netip.MustParsePrefix("172.20.0.0/16")},
	})
	if err != nil {
		t.Fatalf("OpenFlow = %v", err)
	}
	if err := d.Allow(context.Background(), netip.MustParsePrefix("172.20.0.5/32")); !errors.Is(err, ErrEgressControlPlane) {
		t.Fatalf("Allow = %v, want ErrEgressControlPlane", err)
	}
	if eng.countCalls("POST /containers/gw1/exec") != 0 {
		t.Error("a refused allowance must not reach the gateway")
	}
}

func TestAllowReportsAGatewayThatRefusedTheChange(t *testing.T) {
	eng := newFakeEngine()
	d := openForTest(t, eng)
	eng.update(func(f *fakeEngine) { f.gatewayExit = 1 })
	if err := d.Allow(context.Background(), netip.MustParsePrefix("203.0.113.7/32")); !errors.Is(err, ErrAllowRefused) {
		t.Fatalf("Allow = %v, want ErrAllowRefused", err)
	}
}

// The engine answers on the flow bridge's own address, on its API port. An allowance over
// that address would reach the engine, so it is refused like the control plane.
func TestAllowRefusesTheAddressTheEngineAnswersOnOnTheFlowBridge(t *testing.T) {
	eng := newFakeEngine()
	d := openForTest(t, eng)
	if err := d.Allow(context.Background(), netip.MustParsePrefix("172.20.0.1/32")); !errors.Is(err, ErrEgressControlPlane) {
		t.Fatalf("Allow = %v, want ErrEgressControlPlane", err)
	}
	if eng.countCalls("POST /containers/gw1/exec") != 0 {
		t.Error("an allowance over the engine's address must not reach the gateway")
	}
}

func TestOpenFlowRefusesAFlowWhoseBridgeHasNoGatewayAddress(t *testing.T) {
	eng := newFakeEngine()
	eng.update(func(f *fakeEngine) { f.bridgeGateway = "" })
	_, err := openWith(t, eng, testEgress())
	if !errors.Is(err, ErrNoBridgeGateway) {
		t.Fatalf("OpenFlow = %v, want ErrNoBridgeGateway", err)
	}
	if eng.countCalls("POST /containers/create") != 0 {
		t.Error("a gateway was started without knowing which engine address to refuse")
	}
	if eng.countCalls("DELETE /networks/net1") != 1 {
		t.Error("the flow network must be removed")
	}
}

func TestOpenFlowRefusesAGatewayImageWithNoHealthCheck(t *testing.T) {
	eng := newFakeEngine()
	eng.update(func(f *fakeEngine) { f.gatewayNoHealth = true })
	_, err := openWith(t, eng, testEgress())
	if !errors.Is(err, ErrGatewayNoHealthcheck) {
		t.Fatalf("OpenFlow = %v, want ErrGatewayNoHealthcheck", err)
	}
	if eng.countCalls("DELETE /containers/gw1", "force=1") != 1 || eng.countCalls("DELETE /networks/net1") != 1 {
		t.Error("a flow that failed to open must remove its gateway and its network")
	}
}

func TestAllowNamesTheExitStatusOfARefusal(t *testing.T) {
	eng := newFakeEngine()
	d := openForTest(t, eng)
	eng.update(func(f *fakeEngine) { f.gatewayExit = 127 })
	err := d.Allow(context.Background(), netip.MustParsePrefix("203.0.113.7/32"))
	if !errors.Is(err, ErrAllowRefused) || !strings.Contains(err.Error(), "exit 127") {
		t.Fatalf("Allow = %v, want ErrAllowRefused naming exit 127", err)
	}
}

func TestCloseRemovesTheGatewayAndTheFlowNetwork(t *testing.T) {
	eng := newFakeEngine()
	d := openForTest(t, eng)
	if err := d.Close(context.Background()); err != nil {
		t.Fatalf("Close = %v", err)
	}
	if eng.countCalls("DELETE /containers/gw1", "force=1") != 1 {
		t.Error("the gateway was not removed")
	}
	if eng.countCalls("DELETE /networks/net1") != 1 {
		t.Error("the flow network was not removed")
	}
}
