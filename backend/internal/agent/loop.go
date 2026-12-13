// Package agent runs one role's loop (spec §5): ask the model, run the tool calls it asks
// for, feed the results back, and stop when it answers or runs out of budget. A role is
// data, so roles are added without changing the loop.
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

// Emit receives each step of the loop, in order, for the event stream.
type Emit func(kind string, payload any)

// Result is what a run produced.
type Result struct {
	Answer    string
	ToolCalls int
}

// Run runs role on objective with the named model. Only the tools the role lists are offered
// to the model, and only those can run. The role prompt and the objective reach the model
// together, since the provider has no system role.
func Run(ctx context.Context, p llm.Provider, model string, role Role, tools map[string]Tool, objective string, emit Emit) (Result, error) {
	if emit == nil {
		emit = func(string, any) {}
	}
	offered := offer(role, tools)
	msgs := []llm.Message{{Role: llm.RoleUser, Content: role.Prompt + "\n\nObjective: " + objective}}
	used := 0
	for {
		resp, err := p.Complete(ctx, msgs, offered, llm.Options{Model: model})
		if err != nil {
			return Result{ToolCalls: used}, err
		}
		if resp.Content != "" {
			emit("message", resp.Content)
		}
		switch resp.StopReason {
		case llm.StopEnd:
			return Result{Answer: resp.Content, ToolCalls: used}, nil
		case llm.StopToolCalls:
		default:
			return Result{ToolCalls: used}, fmt.Errorf("%w: %s", ErrStopped, resp.StopReason)
		}
		if len(resp.ToolCalls) == 0 {
			return Result{ToolCalls: used}, ErrNoToolCall
		}
		msgs = append(msgs, llm.Message{Role: llm.RoleAssistant, Content: resp.Content, ToolCalls: resp.ToolCalls})
		for _, call := range resp.ToolCalls {
			if used >= role.Budget {
				emit("budget_exhausted", map[string]int{"budget": role.Budget})
				return Result{ToolCalls: used}, ErrBudgetExhausted
			}
			used++
			emit("tool_call", map[string]string{"id": call.ID, "name": call.Name, "args": string(call.Args)})
			out := runCall(ctx, role, tools, call)
			emit("tool_result", map[string]string{"id": call.ID, "output": out})
			msgs = append(msgs, llm.Message{Role: llm.RoleTool, ToolCallID: call.ID, Content: out})
		}
	}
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
