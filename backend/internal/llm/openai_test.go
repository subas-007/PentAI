package llm

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

const stopChunk = `{"choices":[{"index":0,"delta":{},"finish_reason":"stop"}]}`

// terminalOnly is the one tool the adapter tests offer the model.
var terminalOnly = []ToolSchema{{Name: "terminal", Parameters: json.RawMessage(`{"type":"object"}`)}}

// streamReply writes chunks the way the provider streams them: one data line
// per chunk, then the [DONE] sentinel. A failed write shows up as a truncated
// reply, which the assertions catch, so its error is discarded here.
func streamReply(w http.ResponseWriter, chunks ...string) {
	w.Header().Set("Content-Type", "text/event-stream")
	for _, c := range chunks {
		_, _ = io.WriteString(w, "data: "+c+"\n\n")
	}
	_, _ = io.WriteString(w, "data: [DONE]\n\n")
}

func newTestAdapter(t *testing.T, h http.HandlerFunc) *OpenAI {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	client := srv.Client()
	client.Timeout = 10 * time.Second
	p, err := NewOpenAI(srv.URL+"/v1", "test-key", client)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestCompleteStreamsTextDeltasInOrder(t *testing.T) {
	p := newTestAdapter(t, func(w http.ResponseWriter, r *http.Request) {
		streamReply(w,
			`{"choices":[{"index":0,"delta":{"role":"assistant","content":"Hel"},"finish_reason":null}]}`,
			`{"choices":[{"index":0,"delta":{"content":"lo"},"finish_reason":null}]}`,
			stopChunk,
		)
	})
	var deltas []string
	resp, err := p.Complete(context.Background(), []Message{{Role: RoleUser, Content: "hi"}}, nil,
		Options{Model: "m", OnText: func(d string) { deltas = append(deltas, d) }})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(deltas, "|") != "Hel|lo" || resp.Content != "Hello" || resp.StopReason != StopEnd {
		t.Fatalf("deltas = %q, resp = %+v; want Hel|lo, Hello, stop", deltas, resp)
	}
}

func TestCompleteAssemblesToolCallsFromFragments(t *testing.T) {
	p := newTestAdapter(t, func(w http.ResponseWriter, r *http.Request) {
		streamReply(w,
			`{"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"id":"call-1","type":"function","function":{"name":"terminal","arguments":""}}]},"finish_reason":null}]}`,
			`{"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"function":{"arguments":"{\"command\":"}}]},"finish_reason":null}]}`,
			`{"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"function":{"arguments":"\"ls\"}"}}]},"finish_reason":null}]}`,
			`{"choices":[{"index":0,"delta":{"tool_calls":[{"index":1,"id":"call-2","type":"function","function":{"name":"terminal","arguments":"{\"command\":\"id\"}"}}]},"finish_reason":null}]}`,
			`{"choices":[{"index":0,"delta":{},"finish_reason":"tool_calls"}]}`,
		)
	})
	resp, err := p.Complete(context.Background(), nil, terminalOnly, Options{Model: "m"})
	if err != nil {
		t.Fatal(err)
	}
	want := []ToolCall{
		{ID: "call-1", Name: "terminal", Args: json.RawMessage(`{"command":"ls"}`)},
		{ID: "call-2", Name: "terminal", Args: json.RawMessage(`{"command":"id"}`)},
	}
	if resp.StopReason != StopToolCalls || len(resp.ToolCalls) != len(want) {
		t.Fatalf("resp = %+v; want two tool calls and stop tool_calls", resp)
	}
	for i := range want {
		if resp.ToolCalls[i].ID != want[i].ID || resp.ToolCalls[i].Name != want[i].Name || string(resp.ToolCalls[i].Args) != string(want[i].Args) {
			t.Errorf("call %d = %+v, want %+v", i, resp.ToolCalls[i], want[i])
		}
	}
}

func TestCompleteAcceptsCallsOnStopAndDefaultsMissingFields(t *testing.T) {
	p := newTestAdapter(t, func(w http.ResponseWriter, r *http.Request) {
		streamReply(w,
			`{"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"type":"function","function":{"name":"terminal","arguments":""}}]},"finish_reason":null}]}`,
			`{"choices":[{"index":0,"delta":{},"finish_reason":"stop"}]}`,
		)
	})
	resp, err := p.Complete(context.Background(), nil, terminalOnly, Options{Model: "m"})
	if err != nil {
		t.Fatal(err)
	}
	if resp.StopReason != StopToolCalls || len(resp.ToolCalls) != 1 {
		t.Fatalf("resp = %+v; want one tool call reported as tool_calls", resp)
	}
	if got := resp.ToolCalls[0]; got.ID != "call_0" || string(got.Args) != "{}" {
		t.Fatalf("call = %+v; want a generated id and empty arguments as {}", got)
	}
}

func TestCompleteSendsModelToolsAndHistory(t *testing.T) {
	var body, auth string
	p := newTestAdapter(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/v1/chat/completions" {
			t.Errorf("request = %s %s, want POST /v1/chat/completions", r.Method, r.URL.Path)
		}
		auth = r.Header.Get("Authorization")
		raw, _ := io.ReadAll(r.Body)
		body = string(raw)
		streamReply(w, stopChunk)
	})
	history := []Message{
		{Role: RoleUser, Content: "scan"},
		{Role: RoleAssistant, ToolCalls: []ToolCall{{ID: "call-1", Name: "terminal", Args: json.RawMessage(`{"command":"ls"}`)}}},
		{Role: RoleTool, ToolCallID: "call-1", Content: "file.txt"},
	}
	tools := []ToolSchema{{Name: "terminal", Description: "run", Parameters: json.RawMessage(`{"type":"object"}`)}}
	if _, err := p.Complete(context.Background(), history, tools, Options{Model: "gpt-test"}); err != nil {
		t.Fatal(err)
	}
	if auth != "Bearer test-key" {
		t.Errorf("Authorization = %q, want the bearer key", auth)
	}
	for _, want := range []string{
		`"model":"gpt-test"`,
		`"stream":true`,
		`"type":"function"`,
		`"role":"tool","content":"file.txt","tool_call_id":"call-1"`,
		`"arguments":"{\"command\":\"ls\"}"`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("request body lacks %s:\n%s", want, body)
		}
	}
}

func TestCompleteRefusesNonOKStatusWithoutEchoingTheKey(t *testing.T) {
	p := newTestAdapter(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = io.WriteString(w, `{"error":"invalid key"}`)
	})
	_, err := p.Complete(context.Background(), nil, nil, Options{Model: "m"})
	if err == nil || !strings.Contains(err.Error(), "401") || strings.Contains(err.Error(), "test-key") {
		t.Fatalf("err = %v, want a 401 error that does not echo the key", err)
	}
}

func TestCompleteRefusesRedirects(t *testing.T) {
	followed := false
	p := newTestAdapter(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/elsewhere" {
			followed = true
			streamReply(w, stopChunk)
			return
		}
		http.Redirect(w, r, "/elsewhere", http.StatusTemporaryRedirect)
	})
	_, err := p.Complete(context.Background(), nil, nil, Options{Model: "m"})
	if err == nil || followed {
		t.Fatalf("err = %v, followed = %v; want refusal without following the redirect", err, followed)
	}
}

func TestCompleteFailsWhenStreamEndsBeforeFinish(t *testing.T) {
	p := newTestAdapter(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, `data: {"choices":[{"index":0,"delta":{"content":"partial"},"finish_reason":null}]}`+"\n\n")
	})
	_, err := p.Complete(context.Background(), nil, nil, Options{Model: "m"})
	if err == nil || !strings.Contains(err.Error(), "before the reply finished") {
		t.Fatalf("err = %v, want a truncated-stream error", err)
	}
}

func TestCompleteStopsAtStreamLimit(t *testing.T) {
	big := `{"choices":[{"index":0,"delta":{"content":"` + strings.Repeat("a", 1<<20) + `"},"finish_reason":null}]}`
	p := newTestAdapter(t, func(w http.ResponseWriter, r *http.Request) {
		chunks := make([]string, 0, 10)
		for range 9 {
			chunks = append(chunks, big)
		}
		streamReply(w, append(chunks, stopChunk)...)
	})
	_, err := p.Complete(context.Background(), nil, nil, Options{Model: "m"})
	// Eight chunks fit under the cap, so the cut lands inside the ninth: partial JSON.
	if err == nil || !strings.Contains(err.Error(), "malformed stream chunk") {
		t.Fatalf("err = %v, want the cut-off chunk to fail as malformed", err)
	}
}

func TestCompleteRejectsMalformedAndInvalidReplies(t *testing.T) {
	cases := []struct {
		name, chunk, wantErr string
	}{
		{"malformed chunk", `{oops`, "malformed stream chunk"},
		{"provider error in the stream", `{"error":{"message":"rate limited; key sk-leak"}}`, "reported an error"},
		{"truncated tool arguments", `{"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"id":"c","type":"function","function":{"name":"terminal","arguments":"{\"command\":"}}]},"finish_reason":"tool_calls"}]}`, "not a JSON object"},
		{"arguments that are not an object", `{"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"id":"c","type":"function","function":{"name":"terminal","arguments":"[1]"}}]},"finish_reason":"tool_calls"}]}`, "not a JSON object"},
		{"tool the caller did not offer", `{"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"id":"c","type":"function","function":{"name":"rm","arguments":"{}"}}]},"finish_reason":"tool_calls"}]}`, "not offered"},
		{"tool index out of order", `{"choices":[{"index":0,"delta":{"tool_calls":[{"index":1,"id":"c","type":"function","function":{"name":"terminal","arguments":"{}"}}]},"finish_reason":"tool_calls"}]}`, "index out of order"},
		{"tool_calls finish without calls", `{"choices":[{"index":0,"delta":{},"finish_reason":"tool_calls"}]}`, "does not match"},
		{"unknown finish reason", `{"choices":[{"index":0,"delta":{},"finish_reason":"content_filter"}]}`, "unsupported finish reason"},
		{"done without a finish reason", `{"choices":[{"index":0,"delta":{"content":"x"},"finish_reason":null}]}`, "ended before the reply finished"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := newTestAdapter(t, func(w http.ResponseWriter, r *http.Request) {
				streamReply(w, tc.chunk)
			})
			_, err := p.Complete(context.Background(), nil, terminalOnly, Options{Model: "m"})
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) || strings.Contains(err.Error(), "sk-leak") {
				t.Fatalf("err = %v, want an error containing %q that does not echo the provider's text", err, tc.wantErr)
			}
		})
	}
}

func TestCompleteHonoursCancellation(t *testing.T) {
	p := newTestAdapter(t, func(w http.ResponseWriter, r *http.Request) {
		streamReply(w, stopChunk)
	})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := p.Complete(ctx, nil, nil, Options{Model: "m"}); !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want context.Canceled", err)
	}
}

func TestNewOpenAIRejectsBadConfiguration(t *testing.T) {
	withTimeout := &http.Client{Timeout: time.Second}
	if _, err := NewOpenAI("https://llm.example.internal/v1", "", withTimeout); err == nil {
		t.Error("empty key: err = nil, want an error")
	}
	if _, err := NewOpenAI("http://llm.example.internal/v1", "k", withTimeout); err == nil {
		t.Error("plain http to a remote host: err = nil, want an error")
	}
	if _, err := NewOpenAI("https://llm.example.internal/v1", "k", &http.Client{}); err == nil {
		t.Error("no client timeout: err = nil, want an error")
	}
}

func TestSecretIsRedactedInFormattingAndLogs(t *testing.T) {
	key := Secret("sk-live-123")
	var logs bytes.Buffer
	slog.New(slog.NewTextHandler(&logs, nil)).Info("adapter", "key", key)
	out := fmt.Sprintf("%v %+v %#v %s", key, key, key, key) + logs.String()
	if strings.Contains(out, "sk-live-123") {
		t.Fatalf("formatted output leaks the key: %s", out)
	}
}
