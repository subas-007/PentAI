package config

import "testing"

// withDocker is validEnv plus a tool engine and the tool image it needs.
func withDocker(host, certPath string) map[string]string {
	env := validEnv()
	env["DOCKER_HOST"] = host
	env["DOCKER_CERT_PATH"] = certPath
	env["DOCKER_TOOL_IMAGE"] = toolImage
	env["DOCKER_EGRESS_IMAGE"] = egressImage
	env["DOCKER_HOST_ADDRESSES"] = "192.0.2.10,198.51.100.0/24"
	return env
}

func TestLoadWithoutDockerLeavesNoEngineConfigured(t *testing.T) {
	cfg, err := load(validEnv())
	if err != nil {
		t.Fatal(err)
	}
	if cfg.DockerHost != "" || cfg.DockerCertPath != "" {
		t.Errorf("DockerHost = %q, DockerCertPath = %q; want none configured", cfg.DockerHost, cfg.DockerCertPath)
	}
}

func TestLoadAcceptsTLSDockerHostWithItsCertificates(t *testing.T) {
	cfg, err := load(withDocker("tcp://docker:2376", "/run/docker-certs/client"))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.DockerHost != "tcp://docker:2376" || cfg.DockerCertPath != "/run/docker-certs/client" {
		t.Errorf("DockerHost = %q, DockerCertPath = %q", cfg.DockerHost, cfg.DockerCertPath)
	}
}

func TestLoadRefusesTheHostSocketAndAnyPlainTransport(t *testing.T) {
	for _, host := range []string{
		"unix:///var/run/docker.sock",
		"npipe:////./pipe/docker_engine",
		"http://docker:2375",
		"docker:2376",
		"tcp:/docker",
	} {
		expectRejectedNaming(t, withDocker(host, "/run/docker-certs/client"), "DOCKER_HOST")
	}
}

func TestLoadRequiresCertificatesForADockerHost(t *testing.T) {
	expectRejectedNaming(t, withDocker("tcp://docker:2376", ""), "DOCKER_CERT_PATH")
}

func TestLoadRefusesAPlaceholderCertPath(t *testing.T) {
	expectRejectedNaming(t, withDocker("tcp://docker:2376", "CHANGE_ME_CERT_PATH"), "DOCKER_CERT_PATH")
}
