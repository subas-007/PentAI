package engine

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"pentagi/backend/internal/agent"
	"pentagi/backend/internal/flow"
	"pentagi/backend/internal/flowstore"
	"pentagi/backend/internal/llm"
	"pentagi/backend/internal/sandbox"
	"pentagi/backend/internal/store"
	"pentagi/backend/internal/testdb"
)

// fixtures are the commands the sandbox answers in these tests.
var fixtures = map[string]sandbox.ExecResult{
	"nmap -sT -p 80 10.0.0.5":                 {Stdout: "80/tcp open\n", ExitCode: 0},
	"sqlmap -u http://10.0.0.5/?id=1 --batch": {Stdout: "db dumped\n", ExitCode: 0},
}

// setup gives a fresh database with one user, a flow started by that user, and an engine
// whose model is the scripted provider and whose sandbox is the replay fake.
func setup(t *testing.T, provider llm.Provider) (*Engine, *flowstore.Store, string, string) {
	t.Helper()
	pool := testdb.Fresh(t, store.Up)
	s := flowstore.New(pool)
	ctx := context.Background()
	var owner string
	if err := pool.QueryRow(ctx,
		`INSERT INTO users (username, password_hash, must_change_password) VALUES ('alice', 'x', false) RETURNING id::text`,
	).Scan(&owner); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	f, err := s.Create(ctx, owner, flowstore.NewFlow{
		Objective:          "Map the lab",
		Scope:              []string{"10.0.0.5"},
		RulesOfEngagement:  "Lab only.",
		EngagementStartsAt: now.Add(-time.Hour),
		EngagementEndsAt:   now.Add(time.Hour),
	}, now)
	if err != nil {
		t.Fatal(err)
	}
	open := func(context.Context, string, []string) (sandbox.Sandbox, func(context.Context) error, error) {
		return sandbox.NewReplay(fixtures), func(context.Context) error { return nil }, nil
	}
	e := New(s, provider, func(string) string { return "model-a" }, open)
	return e, s, owner, f.ID
}

func call(id, name, args string) llm.ToolCall {
	return llm.ToolCall{ID: id, Name: name, Args: json.RawMessage(args)}
}

func calls(cs ...llm.ToolCall) llm.Response {
	return llm.Response{ToolCalls: cs, StopReason: llm.StopToolCalls}
}

func answer(text string) llm.Response {
	return llm.Response{Content: text, StopReason: llm.StopEnd}
}

// planOne is the Primary Agent's first two replies: add one pentester subtask, then answer.
func planOne(goal string) []llm.Response {
	return []llm.Response{
		calls(call("p1", "subtask_list", `{"op":"add","goal":"`+goal+`","role":"pentester"}`)),
		answer("planned one subtask"),
	}
}

// waitStatus polls until the flow reaches one of the wanted statuses.
func waitStatus(t *testing.T, s *flowstore.Store, owner, flowID string, want ...flow.Status) flow.Status {
	t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		f, err := s.Get(context.Background(), owner, flowID)
		if err != nil {
			t.Fatal(err)
		}
		if slices.Contains(want, f.Status) {
			return f.Status
		}
		time.Sleep(20 * time.Millisecond)
	}
	f, _ := s.Get(context.Background(), owner, flowID)
	t.Fatalf("flow stayed %s; want one of %v", f.Status, want)
	return ""
}

// approvalID finds the approval the flow asked for, in its event stream.
func approvalID(t *testing.T, s *flowstore.Store, owner, flowID string) string {
	t.Helper()
	events, err := s.Events(context.Background(), owner, flowID, 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, ev := range events {
		if ev.Kind == "approval_requested" {
			var p struct {
				Approval string `json:"approval"`
			}
			if err := json.Unmarshal(ev.Payload, &p); err != nil {
				t.Fatal(err)
			}
			return p.Approval
		}
	}
	t.Fatal("no approval was requested")
	return ""
}

// moveWindow sets a flow's engagement window relative to now. Create only accepts a window that
// includes now, so a test that needs a closed window moves it directly.
func moveWindow(t *testing.T, flowID string, starts, ends time.Duration) {
	t.Helper()
	pool := testdb.Pool(t, testdb.URL(t))
	if _, err := pool.Exec(context.Background(), `
		UPDATE flows SET engagement_starts_at = now() + make_interval(secs => $2),
		                 engagement_ends_at = now() + make_interval(secs => $3)
		WHERE id = $1`, flowID, starts.Seconds(), ends.Seconds()); err != nil {
		t.Fatal(err)
	}
}

func TestAFlowCannotStartOutsideItsWindow(t *testing.T) {
	e, s, owner, flowID := setup(t, llm.NewMock())
	moveWindow(t, flowID, -2*time.Hour, -time.Hour)
	if err := e.Start(context.Background(), owner, flowID); !errors.Is(err, ErrOutsideWindow) {
		t.Fatalf("Start = %v, want ErrOutsideWindow", err)
	}
	if f, _ := s.Get(context.Background(), owner, flowID); f.Status != flow.Created {
		t.Fatalf("status = %s, want created: a refused start must not move the flow", f.Status)
	}
}

// A run that reaches a closed window stops before the model or any tool is used.
func TestAFlowPastItsWindowRunsNothing(t *testing.T) {
	m := llm.NewMock(planOne("Scan 10.0.0.5")...)
	e, _, owner, flowID := setup(t, m)
	moveWindow(t, flowID, -2*time.Hour, -time.Hour)
	err := e.execute(context.Background(), owner, flowID, sandbox.NewReplay(fixtures))
	if !errors.Is(err, ErrOutsideWindow) {
		t.Fatalf("execute = %v, want ErrOutsideWindow", err)
	}
	if n := len(m.Calls()); n != 0 {
		t.Fatalf("the model was called %d times after the window closed", n)
	}
}

func TestWindowedGateRefusesEveryCallOutsideTheWindow(t *testing.T) {
	now := time.Now()
	cases := []struct {
		name       string
		start, end time.Time
		open       bool
	}{
		{name: "before the window opens", start: now.Add(time.Hour), end: now.Add(2 * time.Hour)},
		{name: "inside the window", start: now.Add(-time.Hour), end: now.Add(time.Hour), open: true},
		{name: "after the window closes", start: now.Add(-2 * time.Hour), end: now.Add(-time.Hour)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			called := false
			next := func(context.Context, llm.ToolCall) (agent.Verdict, string, error) {
				called = true
				return agent.Allow, "", nil
			}
			f := flowstore.Flow{EngagementStartsAt: tc.start, EngagementEndsAt: tc.end}
			_, _, err := windowed(f, next)(context.Background(), call("c1", "terminal", `{}`))
			if tc.open != called {
				t.Fatalf("the gate reached the next gate = %v, want %v", called, tc.open)
			}
			if !tc.open && !errors.Is(err, ErrOutsideWindow) {
				t.Fatalf("err = %v, want ErrOutsideWindow", err)
			}
		})
	}
}

func TestAFlowRunsEndToEndOnAnAllowedCommand(t *testing.T) {
	script := append(planOne("Scan 10.0.0.5"),
		calls(call("s1", "terminal", `{"command":"nmap -sT -p 80 10.0.0.5"}`)),
		answer("port 80 is open"),
	)
	provider := llm.NewMock(script...)
	e, s, owner, flowID := setup(t, provider)
	ctx := context.Background()

	if err := e.Start(ctx, owner, flowID); err != nil {
		t.Fatalf("Start = %v", err)
	}
	waitStatus(t, s, owner, flowID, flow.Finished)

	subs, err := s.Subtasks(ctx, owner, flowID)
	if err != nil || len(subs) != 1 || subs[0].Status != flow.Finished || subs[0].Result != "port 80 is open" {
		t.Fatalf("subtasks = %+v, %v; want one finished subtask with its result", subs, err)
	}
	events, _ := s.Events(ctx, owner, flowID, 0)
	kinds := make([]string, 0, len(events))
	for _, ev := range events {
		kinds = append(kinds, ev.Kind)
	}
	for _, want := range []string{"status", "tool_call", "tool_result", "message", "subtask_status"} {
		if !slices.Contains(kinds, want) {
			t.Errorf("events %v lack %q", kinds, want)
		}
	}
	// The pentester read the sandbox's output back.
	pentesterReply := provider.Calls()[3].Messages
	if got := pentesterReply[len(pentesterReply)-1].Content; !strings.Contains(got, "80/tcp open") {
		t.Errorf("the pentester read back %q, want the scan's output", got)
	}
}

// A Tier 2 command waits for a person. Approving it runs it, and the flow then finishes.
func TestATierTwoCommandWaitsForApprovalThenRuns(t *testing.T) {
	script := append(planOne("Exploit 10.0.0.5"),
		calls(call("s1", "terminal", `{"command":"sqlmap -u http://10.0.0.5/?id=1 --batch"}`)),
		answer("dumped the database"),
	)
	provider := llm.NewMock(script...)
	e, s, owner, flowID := setup(t, provider)
	ctx := context.Background()

	if err := e.Start(ctx, owner, flowID); err != nil {
		t.Fatal(err)
	}
	waitStatus(t, s, owner, flowID, flow.Waiting)
	id := approvalID(t, s, owner, flowID)

	if err := e.Decide(ctx, owner, id, true); err != nil {
		t.Fatalf("Decide(approve) = %v", err)
	}
	waitStatus(t, s, owner, flowID, flow.Finished)
	reply := provider.Calls()[3].Messages
	if got := reply[len(reply)-1].Content; !strings.Contains(got, "db dumped") {
		t.Errorf("the pentester read back %q, want the approved command's output", got)
	}
	if err := e.Decide(ctx, owner, id, false); !errors.Is(err, flowstore.ErrNotPending) {
		t.Errorf("second decision = %v, want ErrNotPending", err)
	}
}

// A refused command is not run, and the pentester is told so.
func TestADeniedCommandIsNotRunAndThePentesterIsTold(t *testing.T) {
	script := append(planOne("Exploit 10.0.0.5"),
		calls(call("s1", "terminal", `{"command":"sqlmap -u http://10.0.0.5/?id=1 --batch"}`)),
		answer("could not exploit"),
	)
	provider := llm.NewMock(script...)
	e, s, owner, flowID := setup(t, provider)
	ctx := context.Background()

	if err := e.Start(ctx, owner, flowID); err != nil {
		t.Fatal(err)
	}
	waitStatus(t, s, owner, flowID, flow.Waiting)
	if err := e.Decide(ctx, owner, approvalID(t, s, owner, flowID), false); err != nil {
		t.Fatalf("Decide(deny) = %v", err)
	}
	waitStatus(t, s, owner, flowID, flow.Finished)
	reply := provider.Calls()[3].Messages
	if got := reply[len(reply)-1].Content; got != "denied by the operator" {
		t.Errorf("the pentester read back %q, want the refusal", got)
	}
}

// A question pauses the primary run. The answer goes back to the model, which then plans.
func TestAQuestionPausesThePrimaryUntilAnswered(t *testing.T) {
	provider := llm.NewMock(
		calls(call("q1", "ask_user", `{"question":"Which subnet?"}`)),
		calls(call("p1", "subtask_list", `{"op":"add","goal":"Scan the subnet","role":"pentester"}`)),
		answer("planned the subnet scan"),
		answer("the subnet is scanned"),
	)
	e, s, owner, flowID := setup(t, provider)
	ctx := context.Background()

	if err := e.Start(ctx, owner, flowID); err != nil {
		t.Fatal(err)
	}
	waitStatus(t, s, owner, flowID, flow.Waiting)
	if err := e.Answer(ctx, owner, flowID, "10.0.0.0/24"); err != nil {
		t.Fatalf("Answer = %v", err)
	}
	waitStatus(t, s, owner, flowID, flow.Finished)
	second := provider.Calls()[1].Messages
	if got := second[len(second)-1].Content; got != "10.0.0.0/24" {
		t.Errorf("the model read back %q, want the operator's answer", got)
	}
}

// Stopping a waiting flow keeps its approval. Starting it again resumes the wait, without
// asking for a second approval of the same command.
func TestStopAndStartKeepTheWaitAndItsApproval(t *testing.T) {
	script := append(planOne("Exploit 10.0.0.5"),
		calls(call("s1", "terminal", `{"command":"sqlmap -u http://10.0.0.5/?id=1 --batch"}`)),
		answer("dumped the database"),
	)
	e, s, owner, flowID := setup(t, llm.NewMock(script...))
	ctx := context.Background()

	if err := e.Start(ctx, owner, flowID); err != nil {
		t.Fatal(err)
	}
	waitStatus(t, s, owner, flowID, flow.Waiting)
	if err := e.Stop(ctx, owner, flowID); err != nil {
		t.Fatalf("Stop = %v", err)
	}
	waitStatus(t, s, owner, flowID, flow.Stopped)
	if err := e.Start(ctx, owner, flowID); err != nil {
		t.Fatalf("Start after stop = %v", err)
	}
	waitStatus(t, s, owner, flowID, flow.Waiting)

	events, _ := s.Events(ctx, owner, flowID, 0)
	requested := 0
	for _, ev := range events {
		if ev.Kind == "approval_requested" {
			requested++
		}
	}
	if requested != 1 {
		t.Fatalf("approvals requested = %d, want exactly 1 across the stop and start", requested)
	}
	if err := e.Decide(ctx, owner, approvalID(t, s, owner, flowID), true); err != nil {
		t.Fatalf("Decide = %v", err)
	}
	waitStatus(t, s, owner, flowID, flow.Finished)
}

func TestTheStateOfAFlowLimitsWhatCanBeDone(t *testing.T) {
	script := append(planOne("Scan"), calls(call("s1", "terminal", `{"command":"nmap -sT -p 80 10.0.0.5"}`)), answer("done"))
	e, s, owner, flowID := setup(t, llm.NewMock(script...))
	ctx := context.Background()

	if err := e.Answer(ctx, owner, flowID, "x"); !errors.Is(err, ErrNotWaiting) {
		t.Errorf("Answer on a created flow = %v, want ErrNotWaiting", err)
	}
	if err := e.Stop(ctx, owner, flowID); !errors.Is(err, ErrNotStoppable) {
		t.Errorf("Stop on a created flow = %v, want ErrNotStoppable", err)
	}
	if err := e.Start(ctx, owner, flowID); err != nil {
		t.Fatal(err)
	}
	waitStatus(t, s, owner, flowID, flow.Finished)
	if err := e.Start(ctx, owner, flowID); !errors.Is(err, ErrNotStartable) {
		t.Errorf("Start on a finished flow = %v, want ErrNotStartable", err)
	}
}
