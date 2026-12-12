package harness

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"pentagi/backend/internal/llm"
	"pentagi/backend/internal/sandbox"
)

// sendLine writes one stream line. A failed write fails the test instead of
// silently truncating the reply.
func sendLine(t *testing.T, w io.Writer, line string) {
	t.Helper()
	if _, err := io.WriteString(w, line); err != nil {
		t.Errorf("write stream line: %v", err)
	}
}

// TestAgentCallsOneToolThroughOpenAIAdapter is the Phase 2 gate: one agent,
// the real OpenAI-compatible adapter, and one tool call run in the sandbox. The
// model is a fake server on loopback, so nothing leaves the test.
func TestAgentCallsOneToolThroughOpenAIAdapter(t *testing.T) {
	var requests atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.Header.Get("Authorization"); got != "Bearer gate-key" {
			t.Errorf("Authorization = %q, want the bearer key", got)
		}
		raw, _ := io.ReadAll(r.Body)
		n := requests.Add(1)
		w.Header().Set("Content-Type", "text/event-stream")
		switch n {
		case 1:
			sendLine(t, w, `data: {"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"id":"call-1","type":"function","function":{"name":"terminal","arguments":"{\"command\":\"nmap -sV 10.0.0.5\"}"}}]},"finish_reason":null}]}`+"\n\n")
			sendLine(t, w, `data: {"choices":[{"index":0,"delta":{},"finish_reason":"tool_calls"}]}`+"\n\n")
		default:
			if !strings.Contains(string(raw), `"tool_call_id":"call-1"`) || !strings.Contains(string(raw), "22/tcp open ssh") {
				t.Errorf("second request lacks the tool result:\n%s", raw)
			}
			sendLine(t, w, `data: {"choices":[{"index":0,"delta":{"content":"Port 22 is open (ssh)."},"finish_reason":null}]}`+"\n\n")
			sendLine(t, w, `data: {"choices":[{"index":0,"delta":{},"finish_reason":"stop"}]}`+"\n\n")
		}
		sendLine(t, w, "data: [DONE]\n\n")
	}))
	t.Cleanup(srv.Close)

	client := srv.Client()
	client.Timeout = 10 * time.Second
	p, err := llm.NewOpenAI(srv.URL+"/v1", "gate-key", client)
	if err != nil {
		t.Fatal(err)
	}
	sb := sandbox.NewReplay(map[string]sandbox.ExecResult{
		"nmap -sV 10.0.0.5": {Stdout: "22/tcp open ssh", ExitCode: 0},
	})

	got, err := runAgent(context.Background(), p, sb, "scan 10.0.0.5")
	if err != nil {
		t.Fatal(err)
	}
	if got != "Port 22 is open (ssh)." || requests.Load() != 2 {
		t.Fatalf("answer = %q after %d requests; want the final answer after 2", got, requests.Load())
	}
}
