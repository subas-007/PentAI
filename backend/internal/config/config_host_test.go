package config

import "testing"

func TestLoadRequiresTheHostAddressesWhenAnEngineIsConfigured(t *testing.T) {
	env := withDocker("tcp://docker:2376", "/run/docker-certs/client")
	delete(env, "DOCKER_HOST_ADDRESSES")
	expectRejectedNaming(t, env, "DOCKER_HOST_ADDRESSES")
}

func TestLoadRefusesAnEmptyEntryInTheHostAddresses(t *testing.T) {
	env := withDocker("tcp://docker:2376", "/run/docker-certs/client")
	env["DOCKER_HOST_ADDRESSES"] = "192.0.2.10,,198.51.100.0/24"
	expectRejectedNaming(t, env, "DOCKER_HOST_ADDRESSES")
}

func TestLoadRefusesAHostAddressThatIsNotAnAddress(t *testing.T) {
	env := withDocker("tcp://docker:2376", "/run/docker-certs/client")
	env["DOCKER_HOST_ADDRESSES"] = "host.example.com"
	expectRejectedNaming(t, env, "DOCKER_HOST_ADDRESSES")
}

func TestLoadKeepsTheHostAddressesAsPrefixes(t *testing.T) {
	cfg, err := load(withDocker("tcp://docker:2376", "/run/docker-certs/client"))
	if err != nil {
		t.Fatal(err)
	}
	// withDocker sets "192.0.2.10,198.51.100.0/24": a bare address becomes a single-address prefix.
	got := make([]string, len(cfg.HostAddresses))
	for i, p := range cfg.HostAddresses {
		got[i] = p.String()
	}
	want := []string{"192.0.2.10/32", "198.51.100.0/24"}
	if len(got) != len(want) || got[0] != want[0] || got[1] != want[1] {
		t.Fatalf("HostAddresses = %v, want %v", got, want)
	}
}

func TestLoadNeedsNoHostAddressesWithoutAnEngine(t *testing.T) {
	cfg, err := load(validEnv())
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.HostAddresses) != 0 {
		t.Errorf("HostAddresses = %v, want none without an engine", cfg.HostAddresses)
	}
}
