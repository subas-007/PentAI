package config

import "testing"

const toolImage = "docker.io/library/alpine@sha256:bc21487101ae47172509130ee1092cc273a831968d64b617776d1f69c81e42ab"

func TestLoadRequiresAToolImageWhenAnEngineIsConfigured(t *testing.T) {
	env := withDocker("tcp://docker:2376", "/run/docker-certs/client")
	delete(env, "DOCKER_TOOL_IMAGE")
	expectRejectedNaming(t, env, "DOCKER_TOOL_IMAGE")
}

func TestLoadKeepsTheConfiguredToolImage(t *testing.T) {
	cfg, err := load(withDocker("tcp://docker:2376", "/run/docker-certs/client"))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.DockerToolImage != toolImage {
		t.Errorf("DockerToolImage = %q, want the configured image", cfg.DockerToolImage)
	}
}

func TestLoadRefusesAPlaceholderToolImage(t *testing.T) {
	env := withDocker("tcp://docker:2376", "/run/docker-certs/client")
	env["DOCKER_TOOL_IMAGE"] = "CHANGE_ME_TOOL_IMAGE"
	expectRejectedNaming(t, env, "DOCKER_TOOL_IMAGE")
}

func TestLoadNeedsNoToolImageWithoutAnEngine(t *testing.T) {
	cfg, err := load(validEnv())
	if err != nil {
		t.Fatal(err)
	}
	if cfg.DockerToolImage != "" {
		t.Errorf("DockerToolImage = %q, want none without an engine", cfg.DockerToolImage)
	}
}
