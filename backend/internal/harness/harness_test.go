// Package harness holds the Phase 0 end-to-end smoke test. It runs one agent
// loop against the mock LLM and the replay sandbox, with network egress and
// tool execution blocked, so CI can run it without touching a real target.
package harness

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"
	"testing"

	"pentagi/backend/internal/llm"
	"pentagi/backend/internal/sandbox"
)

func TestMain(m *testing.M) {
	// Tripwire only: blocks the default HTTP client, and clears PATH so that
	// bare-name exec lookups (docker included) fail to resolve.
	// It is not a network sandbox; real egress blocking belongs to the CI runner.
	http.DefaultTransport = denyEgress{}
	if err := os.Setenv("PATH", ""); err != nil {
		fmt.Fprintln(os.Stderr, "harness: cannot clear PATH, refusing to run:", err)
		os.Exit(1)
	}
	os.Exit(m.Run())
}

type denyEgress struct{}

func (denyEgress) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, errors.New("harness: network egress is denied in tests")
}

const maxRounds = 5

var terminalTool = llm.ToolSchema{
	Name:        "terminal",
	Description: "Run one shell command in the flow sandbox.",
	Parameters:  json.RawMessage(`{"type":"object","properties":{"command":{"type":"string"}},"required":["command"]}`),
}

// runAgent is the Phase 0 smoke loop: ask the model, run each requested
// terminal call in the sandbox, feed the output back, and stop at a final answer.
func runAgent(ctx context.Context, p llm.Provider, sb sandbox.Sandbox, objective string) (string, error) {
	msgs := []llm.Message{{Role: llm.RoleUser, Content: objective}}
	for range maxRounds {
		resp, err := p.Complete(ctx, msgs, []llm.ToolSchema{terminalTool}, llm.Options{Model: "mock-model"})
		if err != nil {
			return "", err
		}
		if resp.StopReason == llm.StopEnd {
			return resp.Content, nil
		}
		if resp.StopReason != llm.StopToolCalls {
			return "", fmt.Errorf("harness: unexpected stop reason %q", resp.StopReason)
		}
		msgs = append(msgs, llm.Message{Role: llm.RoleAssistant, ToolCalls: resp.ToolCalls})
		for _, call := range resp.ToolCalls {
			out, err := runTerminal(ctx, sb, call)
			if err != nil {
				return "", err
			}
			msgs = append(msgs, llm.Message{Role: llm.RoleTool, ToolCallID: call.ID, Content: out})
		}
	}
	return "", fmt.Errorf("harness: no final answer after %d rounds", maxRounds)
}

func runTerminal(ctx context.Context, sb sandbox.Sandbox, call llm.ToolCall) (string, error) {
	if call.Name != terminalTool.Name {
		return "", fmt.Errorf("harness: unexpected tool %q", call.Name)
	}
	var args struct {
		Command string `json:"command"`
	}
	if err := json.Unmarshal(call.Args, &args); err != nil {
		return "", fmt.Errorf("harness: bad terminal args: %w", err)
	}
	res, err := sb.Exec(ctx, sandbox.ExecRequest{Command: args.Command})
	if err != nil {
		return "", err
	}
	return res.Stdout, nil
}

func TestAgentRunsTerminalCallThroughSandbox(t *testing.T) {
	sb := sandbox.NewReplay(map[string]sandbox.ExecResult{
		"nmap -sV 10.0.0.5": {Stdout: "22/tcp open ssh", ExitCode: 0},
	})
	model := llm.NewMock(
		llm.Response{
			StopReason: llm.StopToolCalls,
			ToolCalls: []llm.ToolCall{{
				ID:   "call-1",
				Name: "terminal",
				Args: json.RawMessage(`{"command":"nmap -sV 10.0.0.5"}`),
			}},
		},
		llm.Response{StopReason: llm.StopEnd, Content: "Port 22 is open (ssh)."},
	)

	got, err := runAgent(context.Background(), model, sb, "scan 10.0.0.5")
	if err != nil {
		t.Fatal(err)
	}
	if got != "Port 22 is open (ssh)." {
		t.Fatalf("answer = %q", got)
	}
	calls := model.Calls()
	if len(calls) != 2 {
		t.Fatalf("model calls = %d, want 2", len(calls))
	}
	last := calls[1].Messages[len(calls[1].Messages)-1]
	if last.Role != llm.RoleTool || last.ToolCallID != "call-1" || !strings.Contains(last.Content, "22/tcp open ssh") {
		t.Fatalf("tool result not fed back to model: %+v", last)
	}
}

func TestAgentFailsLoudOnUnrecordedCommand(t *testing.T) {
	sb := sandbox.NewReplay(nil)
	model := llm.NewMock(llm.Response{
		StopReason: llm.StopToolCalls,
		ToolCalls: []llm.ToolCall{{
			ID:   "call-1",
			Name: "terminal",
			Args: json.RawMessage(`{"command":"nmap 10.0.0.5"}`),
		}},
	})
	_, err := runAgent(context.Background(), model, sb, "scan 10.0.0.5")
	if !errors.Is(err, sandbox.ErrNoFixture) {
		t.Fatalf("err = %v, want ErrNoFixture", err)
	}
}

func TestAgentRejectsUnknownStopReason(t *testing.T) {
	model := llm.NewMock(llm.Response{Content: "done"}) // no stop reason set
	_, err := runAgent(context.Background(), model, sandbox.NewReplay(nil), "anything")
	if err == nil || !strings.Contains(err.Error(), "unexpected stop reason") {
		t.Fatalf("err = %v, want unexpected stop reason", err)
	}
}

func TestEgressGuardIsArmed(t *testing.T) {
	_, err := http.Get("http://127.0.0.1:1/")
	if err == nil || !strings.Contains(err.Error(), "egress is denied") {
		t.Fatalf("err = %v, want the egress guard to refuse", err)
	}
}

func TestAgentStopsWhenModelScriptRunsOut(t *testing.T) {
	_, err := runAgent(context.Background(), llm.NewMock(), sandbox.NewReplay(nil), "anything")
	if !errors.Is(err, llm.ErrScriptExhausted) {
		t.Fatalf("err = %v, want ErrScriptExhausted", err)
	}
}
