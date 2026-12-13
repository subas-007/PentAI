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

// allowAll is a gate that runs every call.
func allowAll(context.Context, llm.ToolCall) (Verdict, string, error) { return Allow, "", nil }

// run drives a run to its end or its first pause, with the gate and the emitted kinds.
func run(t *testing.T, p llm.Provider, role Role, tools map[string]Tool, st State, gate Gate, kinds *[]string) (State, Result) {
	t.Helper()
	emit := func(kind string, _ any) {
		if kinds != nil {
			*kinds = append(*kinds, kind)
		}
	}
	st, res, err := Continue(context.Background(), p, "model-a", role, tools, st, gate, emit)
	if err != nil {
		t.Fatalf("Continue = %v", err)
	}
	return st, res
}

func TestRunAnswersAfterOneToolCall(t *testing.T) {
	terminal := &fakeTool{name: "terminal", out: "80/tcp open"}
	mock := llm.NewMock(
		calls(call("c1", "terminal", `{"command":"nmap 10.0.0.5"}`)),
		answer("port 80 is open"),
	)
	var kinds []string
	st := Start(pentester(3), "scan the target")
	_, res := run(t, mock, pentester(3), map[string]Tool{"terminal": terminal}, st, allowAll, &kinds)
	if res.Answer != "port 80 is open" || res.Paused || res.Calls != 1 || terminal.runs != 1 {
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
	role := Role{Name: "pentester", Prompt: "Test the target.", Tools: []string{"terminal"}, Budget: 1}
	tools := map[string]Tool{"terminal": &fakeTool{name: "terminal"}, "file": &fakeTool{name: "file"}}
	run(t, mock, role, tools, Start(role, "the objective"), allowAll, nil)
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
	mock := llm.NewMock(calls(call("c1", "terminal", `{"command":"id"}`)), answer("done"))
	role := Role{Name: "reporter", Prompt: "Write the report.", Tools: []string{"file"}, Budget: 2}
	run(t, mock, role, map[string]Tool{"terminal": terminal}, Start(role, "report"), allowAll, nil)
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
	mock := llm.NewMock(calls(call("c1", "terminal", `{"command":"a"}`), call("c2", "terminal", `{"command":"b"}`)))
	st := Start(pentester(1), "go")
	_, _, err := Continue(context.Background(), mock, "m", pentester(1), map[string]Tool{"terminal": terminal}, st, allowAll, nil)
	if !errors.Is(err, ErrBudgetExhausted) {
		t.Fatalf("Continue = %v, want ErrBudgetExhausted", err)
	}
	if terminal.runs != 1 {
		t.Fatalf("runs = %d, want the first call only", terminal.runs)
	}
	if n := len(mock.Calls()); n != 1 {
		t.Errorf("the model was asked %d times; want 1 once the budget is spent", n)
	}
}

// A failing tool is a result the model can act on, not a failure of the run.
func TestRunReturnsAToolFailureToTheModel(t *testing.T) {
	terminal := &fakeTool{name: "terminal", err: errors.New("command timed out")}
	mock := llm.NewMock(calls(call("c1", "terminal", `{"command":"sleep 9"}`)), answer("it timed out"))
	_, res := run(t, mock, pentester(2), map[string]Tool{"terminal": terminal}, Start(pentester(2), "go"), allowAll, nil)
	if res.Answer != "it timed out" {
		t.Fatalf("answer = %q, want the model to finish after the failure", res.Answer)
	}
	reply := mock.Calls()[1].Messages
	if got := reply[len(reply)-1].Content; got != "error: command timed out" {
		t.Errorf("the model read back %q, want the error text", got)
	}
}

func TestRunReturnsAProviderFailure(t *testing.T) {
	mock := llm.NewMock() // no responses: the first call fails
	_, _, err := Continue(context.Background(), mock, "m", pentester(2), nil, Start(pentester(2), "go"), allowAll, nil)
	if !errors.Is(err, llm.ErrScriptExhausted) {
		t.Fatalf("Continue = %v, want the provider's error", err)
	}
}

// A model that stops for a reason other than an answer or a tool call has not finished.
func TestRunRefusesAStopThatIsNotAnAnswerOrACall(t *testing.T) {
	mock := llm.NewMock(llm.Response{StopReason: llm.StopLength})
	_, _, err := Continue(context.Background(), mock, "m", pentester(2), nil, Start(pentester(2), "go"), allowAll, nil)
	if !errors.Is(err, ErrStopped) {
		t.Fatalf("Continue = %v, want ErrStopped", err)
	}
}

// A model that asks for tools and names none has said nothing usable.
func TestRunRefusesAToolRequestWithNoCall(t *testing.T) {
	mock := llm.NewMock(llm.Response{StopReason: llm.StopToolCalls})
	_, _, err := Continue(context.Background(), mock, "m", pentester(2), nil, Start(pentester(2), "go"), allowAll, nil)
	if !errors.Is(err, ErrNoToolCall) {
		t.Fatalf("Continue = %v, want ErrNoToolCall", err)
	}
}

// A held call stops the run before it executes. Nothing else runs while it waits.
func TestAHeldCallPausesTheRunBeforeItRuns(t *testing.T) {
	terminal := &fakeTool{name: "terminal", out: "root"}
	mock := llm.NewMock(calls(call("c1", "terminal", `{"command":"sqlmap --os-shell"}`)), answer("done"))
	hold := func(context.Context, llm.ToolCall) (Verdict, string, error) { return Hold, "tier 2", nil }
	st, res := run(t, mock, pentester(5), map[string]Tool{"terminal": terminal}, Start(pentester(5), "go"), hold, nil)
	if !res.Paused || terminal.runs != 0 {
		t.Fatalf("paused = %v, runs = %d; want a pause before the call runs", res.Paused, terminal.runs)
	}
	if !st.Held || st.Queue[0].ID != "c1" {
		t.Fatalf("held = %v, queue = %+v, want call c1 held", st.Held, st.Queue)
	}
}

// Once released, the held call runs, and the model continues from its result.
func TestAReleasedCallRunsAndTheRunContinues(t *testing.T) {
	terminal := &fakeTool{name: "terminal", out: "root"}
	mock := llm.NewMock(calls(call("c1", "terminal", `{"command":"x"}`)), answer("got a shell"))
	hold := func(context.Context, llm.ToolCall) (Verdict, string, error) { return Hold, "tier 2", nil }
	tools := map[string]Tool{"terminal": terminal}
	st, _ := run(t, mock, pentester(5), tools, Start(pentester(5), "go"), hold, nil)
	st, err := Release(st)
	if err != nil {
		t.Fatal(err)
	}
	_, res := run(t, mock, pentester(5), tools, st, hold, nil)
	if res.Answer != "got a shell" || terminal.runs != 1 {
		t.Fatalf("result = %+v, runs = %d; want the call to run once and the answer", res, terminal.runs)
	}
}

// A held question is settled with text. The model reads the text as the call's result.
func TestASettledCallGivesTheModelItsText(t *testing.T) {
	ask := &fakeTool{name: "ask_user"}
	mock := llm.NewMock(calls(call("q1", "ask_user", `{"question":"which subnet?"}`)), answer("scanning it"))
	role := Role{Name: "primary", Prompt: "Plan.", Tools: []string{"ask_user"}, Budget: 3}
	hold := func(context.Context, llm.ToolCall) (Verdict, string, error) { return Hold, "question", nil }
	st, _ := run(t, mock, role, map[string]Tool{"ask_user": ask}, Start(role, "go"), hold, nil)
	st, err := Settle(st, "10.0.1.0/24")
	if err != nil {
		t.Fatal(err)
	}
	_, res := run(t, mock, role, map[string]Tool{"ask_user": ask}, st, hold, nil)
	if res.Answer != "scanning it" || ask.runs != 0 {
		t.Fatalf("result = %+v, ask runs = %d; want the answer and no run of the question", res, ask.runs)
	}
	reply := mock.Calls()[1].Messages
	if got := reply[len(reply)-1].Content; got != "10.0.1.0/24" {
		t.Errorf("the model read back %q, want the operator's answer", got)
	}
}

// A refused call is not run, and the model is told why.
func TestADeniedCallIsNotRunAndTheModelIsTold(t *testing.T) {
	terminal := &fakeTool{name: "terminal"}
	mock := llm.NewMock(calls(call("c1", "terminal", `{"command":"x"}`)), answer("ok"))
	deny := func(context.Context, llm.ToolCall) (Verdict, string, error) { return Deny, "outside the scope", nil }
	_, res := run(t, mock, pentester(5), map[string]Tool{"terminal": terminal}, Start(pentester(5), "go"), deny, nil)
	if terminal.runs != 0 || res.Answer != "ok" {
		t.Fatalf("runs = %d, answer = %q; want no run and a finished answer", terminal.runs, res.Answer)
	}
	reply := mock.Calls()[1].Messages
	if got := reply[len(reply)-1].Content; got != "denied: outside the scope" {
		t.Errorf("the model read back %q", got)
	}
}

// A round with several calls can pause in the middle. The calls after the held one run once
// it is resolved, in order.
func TestARoundResumesAfterAPauseInTheMiddle(t *testing.T) {
	terminal := &fakeTool{name: "terminal", out: "ok"}
	mock := llm.NewMock(calls(
		call("a", "terminal", `{"command":"one"}`),
		call("b", "terminal", `{"command":"two"}`),
		call("c", "terminal", `{"command":"three"}`),
	), answer("all done"))
	holdSecond := func(_ context.Context, c llm.ToolCall) (Verdict, string, error) {
		if c.ID == "b" {
			return Hold, "tier 2", nil
		}
		return Allow, "", nil
	}
	tools := map[string]Tool{"terminal": terminal}
	st, _ := run(t, mock, pentester(5), tools, Start(pentester(5), "go"), holdSecond, nil)
	if terminal.runs != 1 {
		t.Fatalf("before the pause runs = %d, want 1", terminal.runs)
	}
	st, err := Release(st)
	if err != nil {
		t.Fatal(err)
	}
	_, res := run(t, mock, pentester(5), tools, st, holdSecond, nil)
	if res.Answer != "all done" || terminal.runs != 3 {
		t.Fatalf("runs = %d, answer = %q; want all three calls and the answer", terminal.runs, res.Answer)
	}
}

// The state is stored between runs as JSON, so a run resumes from what was saved.
func TestAStoredStateResumesFromItsJSON(t *testing.T) {
	terminal := &fakeTool{name: "terminal", out: "ok"}
	mock := llm.NewMock(calls(call("c1", "terminal", `{"command":"x"}`)), answer("done"))
	hold := func(context.Context, llm.ToolCall) (Verdict, string, error) { return Hold, "tier 2", nil }
	st, _ := run(t, mock, pentester(5), map[string]Tool{"terminal": terminal}, Start(pentester(5), "go"), hold, nil)
	raw, err := json.Marshal(st)
	if err != nil {
		t.Fatal(err)
	}
	var restored State
	if err := json.Unmarshal(raw, &restored); err != nil {
		t.Fatal(err)
	}
	restored, err = Release(restored)
	if err != nil {
		t.Fatal(err)
	}
	_, res := run(t, mock, pentester(5), map[string]Tool{"terminal": terminal}, restored, hold, nil)
	if res.Answer != "done" || terminal.runs != 1 {
		t.Fatalf("resumed run = %+v, runs = %d; want the call to run and the answer", res, terminal.runs)
	}
}

// Release and Settle only apply to a held call.
func TestReleaseAndSettleNeedAHeldCall(t *testing.T) {
	st := Start(pentester(5), "go")
	if _, err := Release(st); !errors.Is(err, ErrNotHeld) {
		t.Errorf("Release with nothing held = %v, want ErrNotHeld", err)
	}
	if _, err := Settle(st, "x"); !errors.Is(err, ErrNotHeld) {
		t.Errorf("Settle with nothing held = %v, want ErrNotHeld", err)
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
