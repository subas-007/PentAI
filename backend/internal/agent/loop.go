// Package agent runs one role's loop (spec §5): ask the model, run the tool calls it asks
// for, feed the results back, and stop when it answers or runs out of budget. A role is
// data, so roles are added without changing the loop. A run can pause before a call that
// a person must decide, and it resumes from its State, which is plain data the engine stores.
package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"

	"pentagi/backend/internal/llm"
)

var (
	// ErrBudgetExhausted means the role made as many tool calls as its budget allows. The next
	// call is not run.
	ErrBudgetExhausted = errors.New("agent: tool-call budget exhausted")
	// ErrNoToolCall means the model asked for tools and named none.
	ErrNoToolCall = errors.New("agent: model asked for tools but named none")
	// ErrStopped means the model stopped for a reason other than an answer or a tool call.
	ErrStopped = errors.New("agent: model stopped before finishing")
	// ErrNotHeld means the run has no call waiting for a decision.
	ErrNotHeld = errors.New("agent: no call is waiting for a decision")
)

// Tool is a function a role may call. Run receives the model's JSON arguments, and its text
// result is what the model reads back.
type Tool interface {
	Schema() llm.ToolSchema
	Run(ctx context.Context, args json.RawMessage) (string, error)
}

// Role is what a role is made of: a name, the prompt that sets its job, the tools it may call
// and its tool-call budget.
type Role struct {
	Name   string
	Prompt string
	Tools  []string
	Budget int
}

// Verdict is the gate's answer for one tool call.
type Verdict int

const (
	// Allow runs the call now.
	Allow Verdict = iota
	// Hold pauses the run before the call. A person must decide first.
	Hold
	// Deny refuses the call. The model is told the reason.
	Deny
)

// Gate decides what happens to each tool call before it runs. The string is the reason
// shown to the model for a denial, or to the person for a hold.
type Gate func(ctx context.Context, call llm.ToolCall) (Verdict, string, error)

// Emit receives each step of the loop, in order, for the event stream.
type Emit func(kind string, payload any)

// State is everything a run needs to continue. It is plain data, so the engine can store it
// between requests.
type State struct {
	Messages []llm.Message `json:"messages"`
	// Used counts the tool calls made or refused so far, against the budget.
	Used int `json:"used"`
	// Queue holds the calls from the latest model reply that are not yet answered. Queue[0]
	// is the next one.
	Queue []llm.ToolCall `json:"queue,omitempty"`
	// Held is true while Queue[0] waits for a decision.
	Held bool `json:"held,omitempty"`
	// Released is true once a person has approved Queue[0] to run.
	Released bool `json:"released,omitempty"`
}

// Result is what a run produced so far.
type Result struct {
	Answer string
	// Paused is true when the run stopped before a call that needs a decision.
	Paused bool
	Calls  int
}

// Start returns the state of a new run on objective. The role prompt and the objective reach
// the model together, since the provider has no system role.
func Start(role Role, objective string) State {
	return State{Messages: []llm.Message{{Role: llm.RoleUser, Content: role.Prompt + "\n\nObjective: " + objective}}}
}

// Release lets the held call run on the next Continue.
func Release(st State) (State, error) {
	if !st.Held {
		return st, ErrNotHeld
	}
	st.Released = true
	return st, nil
}

// Settle answers the held call with output, without running it. The model reads output as
// the call's result. A person's answer to a question is settled this way.
func Settle(st State, output string) (State, error) {
	if !st.Held {
		return st, ErrNotHeld
	}
	return finish(st, output), nil
}

// Continue runs the loop from st until the model answers, the run pauses for a decision, or
// the run fails. A run that pauses returns a State that holds the call and everything after
// it. Pass the same role and tools each time.
func Continue(ctx context.Context, p llm.Provider, model string, role Role, tools map[string]Tool, st State, gate Gate, emit Emit) (State, Result, error) {
	if emit == nil {
		emit = func(string, any) {}
	}
	for {
		for len(st.Queue) > 0 {
			c := st.Queue[0]
			if st.Held && !st.Released {
				return st, Result{Paused: true, Calls: st.Used}, nil
			}
			if st.Used >= role.Budget {
				emit("budget_exhausted", map[string]int{"budget": role.Budget})
				return st, Result{Calls: st.Used}, ErrBudgetExhausted
			}
			if !st.Held {
				verdict, reason, err := decide(ctx, gate, c)
				if err != nil {
					return st, Result{Calls: st.Used}, err
				}
				switch verdict {
				case Hold:
					st.Held = true
					emit("held", map[string]string{"id": c.ID, "name": c.Name, "args": string(c.Args), "reason": reason})
					return st, Result{Paused: true, Calls: st.Used}, nil
				case Deny:
					emit("denied", map[string]string{"id": c.ID, "name": c.Name, "reason": reason})
					st = finish(st, "denied: "+reason)
					continue
				}
			}
			st.Held, st.Released = false, false
			emit("tool_call", map[string]string{"id": c.ID, "name": c.Name, "args": string(c.Args)})
			out := runCall(ctx, role, tools, c)
			emit("tool_result", map[string]string{"id": c.ID, "output": out})
			st = finish(st, out)
		}
		resp, err := p.Complete(ctx, st.Messages, offer(role, tools), llm.Options{Model: model})
		if err != nil {
			return st, Result{Calls: st.Used}, err
		}
		if resp.Content != "" {
			emit("message", resp.Content)
		}
		switch resp.StopReason {
		case llm.StopEnd:
			return st, Result{Answer: resp.Content, Calls: st.Used}, nil
		case llm.StopToolCalls:
		default:
			return st, Result{Calls: st.Used}, fmt.Errorf("%w: %s", ErrStopped, resp.StopReason)
		}
		if len(resp.ToolCalls) == 0 {
			return st, Result{Calls: st.Used}, ErrNoToolCall
		}
		st.Messages = append(st.Messages, llm.Message{Role: llm.RoleAssistant, Content: resp.Content, ToolCalls: resp.ToolCalls})
		st.Queue = slices.Clone(resp.ToolCalls)
	}
}

// finish answers Queue[0] with output, counts the call, and removes it from the queue.
func finish(st State, output string) State {
	st.Messages = append(st.Messages, llm.Message{Role: llm.RoleTool, ToolCallID: st.Queue[0].ID, Content: output})
	st.Queue = st.Queue[1:]
	st.Used++
	st.Held, st.Released = false, false
	return st
}

// decide asks the gate about a call, or allows it when there is no gate.
func decide(ctx context.Context, gate Gate, c llm.ToolCall) (Verdict, string, error) {
	if gate == nil {
		return Allow, "", nil
	}
	return gate(ctx, c)
}

// offer returns the schemas of the tools the role is granted and the caller provided.
func offer(role Role, tools map[string]Tool) []llm.ToolSchema {
	var out []llm.ToolSchema
	for _, name := range role.Tools {
		if t, ok := tools[name]; ok {
			out = append(out, t.Schema())
		}
	}
	return out
}

// runCall runs one tool call. A call the role may not make is refused, and a tool failure is
// returned as text. Both go to the model, which can act on them.
func runCall(ctx context.Context, role Role, tools map[string]Tool, call llm.ToolCall) string {
	if !slices.Contains(role.Tools, call.Name) {
		return "error: tool " + call.Name + " is not granted to this role"
	}
	t, ok := tools[call.Name]
	if !ok {
		return "error: tool " + call.Name + " is not available"
	}
	out, err := t.Run(ctx, call.Args)
	if err != nil {
		return "error: " + err.Error()
	}
	return out
}

// Primary is the orchestrator. It owns the objective and delegates. Its tools arrive with
// the subtask tool.
var Primary = Role{
	Name: "primary",
	Prompt: "You own the objective. Break it into subtasks, delegate each to a specialist, " +
		"and synthesize the results. Use only the tools you are given.",
	Tools:  []string{"subtask_list", "ask_user"},
	Budget: 100,
}

// Pentester runs tools against the in-scope target in the sandbox, reads the output and
// chooses the next probe.
var Pentester = Role{
	Name: "pentester",
	Prompt: "You test the in-scope target with the tools in the sandbox. State why before each " +
		"command, read its output, and choose the next probe. Never act outside the scope.",
	Tools:  []string{"terminal", "file"},
	Budget: 100,
}
