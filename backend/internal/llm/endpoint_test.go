package llm

import (
	"strings"
	"testing"
)

func TestParseEndpointAcceptsHTTPSAndLoopbackHTTP(t *testing.T) {
	for _, raw := range []string{
		"https://llm.example.internal/v1",
		"http://127.0.0.1:11434/v1",
		"http://localhost:8000/v1",
		"http://[::1]:8000/v1",
	} {
		if _, err := ParseEndpoint(raw); err != nil {
			t.Errorf("ParseEndpoint(%q) = %v, want nil", raw, err)
		}
	}
}

func TestParseEndpointRefusesUnsafeEndpoints(t *testing.T) {
	cases := map[string]string{
		"plain http to a remote host": "http://llm.example.internal/v1",
		"unsupported scheme":          "ftp://llm.example.internal/v1",
		"credentials in the URL":      "https://user:secret@llm.example.internal/v1",
		"no host":                     "https:///v1",
		"empty":                       "",
		"not a URL":                   "://bad",
		"query string":                "https://llm.example.internal/v1?api-key=abc",
		"empty query marker":          "https://llm.example.internal/v1?",
		"fragment":                    "https://llm.example.internal/v1#frag",
	}
	for name, raw := range cases {
		_, err := ParseEndpoint(raw)
		if err == nil {
			t.Errorf("%s: ParseEndpoint(%q) = nil, want an error", name, raw)
			continue
		}
		if strings.Contains(err.Error(), "secret") || (raw != "" && strings.Contains(err.Error(), raw)) {
			t.Errorf("%s: error %q echoes the endpoint", name, err)
		}
	}
}
