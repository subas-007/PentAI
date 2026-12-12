package config

import (
	"strings"
	"testing"
)

// withLLM is validEnv plus a complete chat-model setting.
func withLLM() map[string]string {
	env := validEnv()
	env["LLM_SERVER_URL"] = "https://llm.example.internal/v1"
	env["LLM_SERVER_KEY"] = "sk-test-key-1234"
	env["LLM_MODEL"] = "gpt-default"
	return env
}

func TestLoadWithoutLLMLeavesNoModelConfigured(t *testing.T) {
	cfg, err := load(validEnv())
	if err != nil {
		t.Fatal(err)
	}
	if cfg.LLM.BaseURL != "" {
		t.Errorf("BaseURL = %q, want none configured", cfg.LLM.BaseURL)
	}
}

func TestLoadUsesRoleOverridesAndDefaultModel(t *testing.T) {
	env := withLLM()
	env["LLM_MODEL_PENTESTER"] = "big-model"
	cfg, err := load(env)
	if err != nil {
		t.Fatal(err)
	}
	if got := cfg.LLM.ModelFor("PENTESTER"); got != "big-model" {
		t.Errorf("ModelFor(PENTESTER) = %q, want big-model", got)
	}
	if got := cfg.LLM.ModelFor("SEARCHER"); got != "gpt-default" {
		t.Errorf("ModelFor(SEARCHER) = %q, want the default", got)
	}
}

func TestLoadRejectsIncompleteLLMSettingsNamingTheKey(t *testing.T) {
	for _, key := range []string{"LLM_SERVER_KEY", "LLM_MODEL"} {
		env := withLLM()
		delete(env, key)
		expectRejectedNaming(t, env, key)
	}
}

func TestLoadRefusesUnsafeLLMEndpointWithoutEchoingIt(t *testing.T) {
	env := withLLM()
	env["LLM_SERVER_URL"] = "https://user:hunter2@llm.example.internal/v1"
	msg := expectRejectedNaming(t, env, "LLM_SERVER_URL")
	if strings.Contains(msg, "hunter2") {
		t.Errorf("error %q echoes the credential", msg)
	}
}

func TestLoadRefusesPlainHTTPToARemoteHost(t *testing.T) {
	env := withLLM()
	env["LLM_SERVER_URL"] = "http://llm.example.internal/v1"
	expectRejectedNaming(t, env, "LLM_SERVER_URL")
}

func TestLoadRefusesNonOpenAIAPIType(t *testing.T) {
	env := withLLM()
	env["LLM_SERVER_API_TYPE"] = "azure"
	expectRejectedNaming(t, env, "LLM_SERVER_API_TYPE")
}

func TestLoadRefusesPlaceholderLLMKey(t *testing.T) {
	env := withLLM()
	env["LLM_SERVER_KEY"] = "CHANGE_ME_LLM_API_KEY"
	expectRejectedNaming(t, env, "LLM_SERVER_KEY")
}
