package tools

import (
	"context"
	"fmt"

	"pentagi/backend/internal/agent"
	"pentagi/backend/internal/llm"
	"pentagi/backend/internal/risk"
)

// Gate decides one tool call before it runs (spec §7). A terminal command runs when it is
// Tier 0 or 1, and waits for a person otherwise. A question waits for the person. File and
// subtask calls work inside the flow and run. A call to a tool not in this table, or with
// malformed arguments, is refused. The gate does not run anything, so it is safe to call
// before the loop decides.
func Gate(_ context.Context, call llm.ToolCall) (agent.Verdict, string, error) {
	switch call.Name {
	case "terminal":
		var a struct {
			Command string `json:"command"`
		}
		if err := decode(call.Args, &a); err != nil {
			return agent.Deny, "malformed terminal arguments", nil
		}
		if tier := risk.Classify(a.Command); tier > 1 {
			return agent.Hold, fmt.Sprintf("tier %d: needs approval", tier), nil
		}
		return agent.Allow, "", nil
	case "file", "subtask_list":
		return agent.Allow, "", nil
	case "ask_user":
		return agent.Hold, "question", nil
	}
	return agent.Deny, "unknown tool " + call.Name, nil
}
