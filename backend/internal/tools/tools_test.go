package tools

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"pentagi/backend/internal/agent"
	"pentagi/backend/internal/llm"
	"pentagi/backend/internal/sandbox"
)

// fakeSandbox answers every command with one fixed result and records what it was asked.
type fakeSandbox struct {
	res      sandbox.ExecResult
	err      error
	commands []sandbox.ExecRequest
	files    []sandbox.FileRequest
	fileRes  sandbox.FileResult
	fileErr  error
}

func (f *fakeSandbox) Exec(_ context.Context, req sandbox.ExecRequest) (sandbox.ExecResult, error) {
	f.commands = append(f.commands, req)
	return f.res, f.err
}

func (f *fakeSandbox) File(_ context.Context, req sandbox.FileRequest) (sandbox.FileResult, error) {
	f.files = append(f.files, req)
	return f.fileRes, f.fileErr
}

func args(t *testing.T, v any) json.RawMessage {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func call(name string, a json.RawMessage) llm.ToolCall {
	return llm.ToolCall{ID: "c1", Name: name, Args: a}
}

func TestTerminalRunsTheCommandAndReturnsItsResult(t *testing.T) {
	sb := &fakeSandbox{res: sandbox.ExecResult{Stdout: "80/tcp open\n", ExitCode: 0}}
	term := Terminal{Sandbox: sb}
	out, err := term.Run(context.Background(), args(t, map[string]any{"command": "nmap -sT 10.0.0.5", "cwd": "scans", "timeout_s": 60}))
	if err != nil {
		t.Fatalf("Run = %v", err)
	}
	if !strings.Contains(out, "exit 0") || !strings.Contains(out, "80/tcp open") {
		t.Errorf("output = %q, want the exit status and stdout", out)
	}
	if got := sb.commands[0]; got.Command != "nmap -sT 10.0.0.5" || got.Cwd != "scans" || got.Timeout.Seconds() != 60 {
		t.Errorf("the sandbox received %+v, want the command, directory and timeout", got)
	}
}

// The model's view of one command is capped, so a noisy tool cannot fill its context.
func TestTerminalCapsWhatTheModelReads(t *testing.T) {
	sb := &fakeSandbox{res: sandbox.ExecResult{Stdout: strings.Repeat("x", 100000)}}
	out, err := Terminal{Sandbox: sb}.Run(context.Background(), args(t, map[string]any{"command": "cat big"}))
	if err != nil {
		t.Fatal(err)
	}
	if len(out) > maxModelBytes+200 || !strings.Contains(out, "truncated") {
		t.Errorf("the model read %d bytes, want the output cut with a note", len(out))
	}
}

func TestTerminalReturnsTheSandboxsRefusal(t *testing.T) {
	sb := &fakeSandbox{err: sandbox.ErrEmptyCommand}
	if _, err := (Terminal{Sandbox: sb}).Run(context.Background(), args(t, map[string]any{"command": "x"})); !errors.Is(err, sandbox.ErrEmptyCommand) {
		t.Fatalf("Run = %v, want the sandbox's refusal", err)
	}
	if _, err := (Terminal{Sandbox: sb}).Run(context.Background(), json.RawMessage(`{"command": 7}`)); err == nil {
		t.Fatal("bad arguments were accepted")
	}
}

func TestFileReadReturnsTheContentAndWriteSendsIt(t *testing.T) {
	sb := &fakeSandbox{fileRes: sandbox.FileResult{Content: []byte("hello")}}
	f := File{Sandbox: sb}
	out, err := f.Run(context.Background(), args(t, map[string]any{"op": "read", "path": "a.txt"}))
	if err != nil || out != "hello" {
		t.Fatalf("read = %q, %v; want the content", out, err)
	}
	if _, err := f.Run(context.Background(), args(t, map[string]any{"op": "write", "path": "b.txt", "content": "x"})); err != nil {
		t.Fatalf("write = %v", err)
	}
	if got := sb.files[1]; got.Op != sandbox.FileWrite || got.Path != "b.txt" || string(got.Content) != "x" {
		t.Errorf("the sandbox received %+v, want the write", got)
	}
}

func TestFileListsEntriesOnePerLine(t *testing.T) {
	sb := &fakeSandbox{fileRes: sandbox.FileResult{Entries: []string{"a", "b"}}}
	out, err := File{Sandbox: sb}.Run(context.Background(), args(t, map[string]any{"op": "list"}))
	if err != nil || out != "a\nb" {
		t.Fatalf("list = %q, %v; want one entry per line", out, err)
	}
}

func TestAskUserNeverRunsItself(t *testing.T) {
	if _, err := (AskUser{}).Run(context.Background(), args(t, map[string]any{"question": "x"})); err == nil {
		t.Fatal("ask_user ran without a person's answer")
	}
}

// The gate is the one place a tool call is allowed, held or refused. Tier 0 and 1 run, and
// Tier 2 waits for a person. Questions always wait. A tool not in the table is refused.
func TestGateDecidesEachCall(t *testing.T) {
	for name, tc := range map[string]struct {
		call llm.ToolCall
		want agent.Verdict
	}{
		"plain nmap runs":                      {call("terminal", args(t, map[string]any{"command": "nmap -sT 10.0.0.5"})), agent.Allow},
		"sqlmap waits":                         {call("terminal", args(t, map[string]any{"command": "sqlmap -u http://x"})), agent.Hold},
		"nmap with a script waits":             {call("terminal", args(t, map[string]any{"command": "nmap --script vulners x"})), agent.Hold},
		"file runs in the sandbox":             {call("file", args(t, map[string]any{"op": "read", "path": "a"})), agent.Allow},
		"subtasks run":                         {call("subtask_list", args(t, map[string]any{"op": "list"})), agent.Allow},
		"a question waits":                     {call("ask_user", args(t, map[string]any{"question": "which subnet?"})), agent.Hold},
		"an unknown tool is refused":           {call("exfiltrate", args(t, map[string]any{})), agent.Deny},
		"a malformed terminal call is refused": {call("terminal", json.RawMessage(`[1]`)), agent.Deny},
	} {
		verdict, _, err := Gate(context.Background(), tc.call)
		if err != nil {
			t.Errorf("%s: Gate = %v", name, err)
		}
		if verdict != tc.want {
			t.Errorf("%s: verdict = %v, want %v", name, verdict, tc.want)
		}
	}
}
