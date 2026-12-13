package agent

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"

	"pentagi/backend/internal/llm"
)

// fakeTool counts its runs and returns a fixed result.
type fakeTool struct {
	name string
	out  string
	err  error
	runs int
	args []string
}

func (f *fakeTool) Schema() llm.ToolSchema {
	return llm.ToolSchema{Name: f.name, Description: "test tool", Parameters: json.RawMessage(`{"type":"object"}`)}
}

func (f *fakeTool) Run(_ context.Context, args json.RawMessage) (string, error) {
	f.runs++
	f.args = append(f.args, string(args))
	return f.out, f.err
}

func call(id, name, args string) llm.ToolCall {
	return llm.ToolCall{ID: id, Name: name, Args: json.RawMessage(args)}
}

func answer(text string) llm.Response {
	return llm.Response{Content: text, StopReason: llm.StopEnd}
}

func calls(cs ...llm.ToolCall) llm.Response {
	return llm.Response{ToolCalls: cs, StopReason: llm.StopToolCalls}
}

func pentester(budget int) Role {
	return Role{Name: "pentester", Prompt: "Test the target.", Tools: []string{"terminal"}, Budget: budget}
}

func TestRunAnswersAfterOneToolCall(t *testing.T) {
	terminal := &fakeTool{name: "terminal", out: "80/tcp open"}
	mock := llm.NewMock(
		calls(call("c1", "terminal", `{"command":"nmap 10.0.0.5"}`)),
		answer("port 80 is open"),
	)
	var kinds []string
	res, err := Run(context.Background(), mock, "model-a", pentester(3),
		map[string]Tool{"terminal": terminal}, "scan the target",
		func(kind string, _ any) { kinds = append(kinds, kind) })
	if err != nil {
		t.Fatalf("Run = %v", err)
	}
	if res.Answer != "port 80 is open" || res.ToolCalls != 1 || terminal.runs != 1 {
		t.Fatalf("result = %+v, runs = %d; want one call and the answer", res, terminal.runs)
	}
	if terminal.args[0] != `{"command":"nmap 10.0.0.5"}` {
		t.Errorf("the tool received %s, want the model's arguments", terminal.args[0])
	}
	if got := strings.Join(kinds, ","); got != "tool_call,tool_result,message" {
		t.Errorf("events = %s, want tool_call,tool_result,message", got)
	}
	second := mock.Calls()[1].Messages
	last := second[len(second)-1]
	if last.Role != llm.RoleTool || last.ToolCallID != "c1" || last.Content != "80/tcp open" {
		t.Errorf("the model read back %+v, want the tool's output against call c1", last)
	}
}

// The role prompt and the objective reach the model together, since the provider has no
// system role. Only the tools the role was granted are offered.
func TestRunOffersOnlyTheGrantedTools(t *testing.T) {
	mock := llm.NewMock(answer("ok"))
	terminal := &fakeTool{name: "terminal"}
	file := &fakeTool{name: "file"}
	role := Role{Name: "pentester", Prompt: "Test the target.", Tools: []string{"terminal"}, Budget: 1}
	if _, err := Run(context.Background(), mock, "m", role,
		map[string]Tool{"terminal": terminal, "file": file}, "the objective", nil); err != nil {
		t.Fatal(err)
	}
	first := mock.Calls()[0]
	if len(first.Tools) != 1 || first.Tools[0].Name != "terminal" {
		t.Errorf("offered tools = %v, want only terminal", first.Tools)
	}
	if !strings.Contains(first.Messages[0].Content, "Test the target.") || !strings.Contains(first.Messages[0].Content, "the objective") {
		t.Errorf("the first message %q lacks the role prompt or the objective", first.Messages[0].Content)
	}
}

// A role may call only what it was granted. A call to anything else is refused, not run.
func TestRunRefusesAToolTheRoleWasNotGranted(t *testing.T) {
	terminal := &fakeTool{name: "terminal", out: "ran"}
	mock := llm.NewMock(
		calls(call("c1", "terminal", `{"command":"id"}`)),
		answer("done"),
	)
	role := Role{Name: "reporter", Prompt: "Write the report.", Tools: []string{"file"}, Budget: 2}
	if _, err := Run(context.Background(), mock, "m", role, map[string]Tool{"terminal": terminal}, "report", nil); err != nil {
		t.Fatal(err)
	}
	if terminal.runs != 0 {
		t.Fatal("a tool the role was not granted ran")
	}
	reply := mock.Calls()[1].Messages
	if got := reply[len(reply)-1].Content; !strings.Contains(got, "not granted") {
		t.Errorf("the model was told %q, want a refusal it can read", got)
	}
}

// The budget is checked before each call. The call that would pass it does not run.
func TestRunStopsBeforeACallThatWouldPassTheBudget(t *testing.T) {
	terminal := &fakeTool{name: "terminal", out: "x"}
	mock := llm.NewMock(calls(
		call("c1", "terminal", `{"command":"a"}`),
		call("c2", "terminal", `{"command":"b"}`),
	))
	res, err := Run(context.Background(), mock, "m", pentester(1), map[string]Tool{"terminal": terminal}, "go", nil)
	if !errors.Is(err, ErrBudgetExhausted) {
		t.Fatalf("Run = %v, want ErrBudgetExhausted", err)
	}
	if terminal.runs != 1 || res.ToolCalls != 1 {
		t.Fatalf("runs = %d, calls = %d; want the first call only", terminal.runs, res.ToolCalls)
	}
	if n := len(mock.Calls()); n != 1 {
		t.Errorf("the model was asked %d times; want 1 once the budget is spent", n)
	}
}

// A failing tool is a result the model can act on, not a failure of the run.
func TestRunReturnsAToolFailureToTheModel(t *testing.T) {
	terminal := &fakeTool{name: "terminal", err: errors.New("command timed out")}
	mock := llm.NewMock(calls(call("c1", "terminal", `{"command":"sleep 9"}`)), answer("it timed out"))
	res, err := Run(context.Background(), mock, "m", pentester(2), map[string]Tool{"terminal": terminal}, "go", nil)
	if err != nil || res.Answer != "it timed out" {
		t.Fatalf("Run = %+v, %v; want the model to finish after the failure", res, err)
	}
	reply := mock.Calls()[1].Messages
	if got := reply[len(reply)-1].Content; got != "error: command timed out" {
		t.Errorf("the model read back %q, want the error text", got)
	}
}

func TestRunReturnsAProviderFailure(t *testing.T) {
	mock := llm.NewMock() // no responses: the first call fails
	_, err := Run(context.Background(), mock, "m", pentester(2), nil, "go", nil)
	if !errors.Is(err, llm.ErrScriptExhausted) {
		t.Fatalf("Run = %v, want the provider's error", err)
	}
}

// A model that stops for a reason other than an answer or a tool call has not finished.
func TestRunRefusesAStopThatIsNotAnAnswerOrACall(t *testing.T) {
	mock := llm.NewMock(llm.Response{StopReason: llm.StopLength})
	if _, err := Run(context.Background(), mock, "m", pentester(2), nil, "go", nil); !errors.Is(err, ErrStopped) {
		t.Fatalf("Run = %v, want ErrStopped", err)
	}
}

// A model that asks for tools and names none has said nothing usable.
func TestRunRefusesAToolRequestWithNoCall(t *testing.T) {
	mock := llm.NewMock(llm.Response{StopReason: llm.StopToolCalls})
	if _, err := Run(context.Background(), mock, "m", pentester(2), nil, "go", nil); !errors.Is(err, ErrNoToolCall) {
		t.Fatalf("Run = %v, want ErrNoToolCall", err)
	}
}

func TestBuiltInRolesAreDataWithTheirBudgets(t *testing.T) {
	for _, r := range []Role{Primary, Pentester} {
		if r.Name == "" || r.Prompt == "" || r.Budget <= 0 {
			t.Errorf("role %+v has no name, prompt or budget", r)
		}
	}
	if !slices.Equal(Pentester.Tools, []string{"terminal", "file"}) {
		t.Errorf("pentester tools = %v, want terminal and file", Pentester.Tools)
	}
	if Primary.Budget != 100 {
		t.Errorf("primary budget = %d, want the general default of 100 (spec §5)", Primary.Budget)
	}
}
