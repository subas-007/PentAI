package tools

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"pentagi/backend/internal/flow"
	"pentagi/backend/internal/flowstore"
	"pentagi/backend/internal/llm"
)

// Subtasks lets the Primary Agent plan its flow: list the subtasks, add one, or set one's
// status. It works only on the flow it is bound to, for the user who owns that flow.
type Subtasks struct {
	Store  *flowstore.Store
	Owner  string
	FlowID string
}

// subtaskStatuses are the statuses the Primary Agent may set. The store checks each move
// against the status table, so an illegal move is refused whatever is set here.
var subtaskStatuses = []string{"running", "finished", "failed"}

// Schema is the tool's name and arguments as the model sees them.
func (Subtasks) Schema() llm.ToolSchema {
	return llm.ToolSchema{
		Name:        "subtask_list",
		Description: "List this flow's subtasks, add one, or set a subtask's status.",
		Parameters: json.RawMessage(`{"type":"object","properties":{` +
			`"op":{"type":"string","enum":["list","add","set_status"]},` +
			`"goal":{"type":"string","description":"For add: what the subtask must achieve."},` +
			`"role":{"type":"string","enum":["primary","pentester"],"description":"For add: who runs it."},` +
			`"subtask_id":{"type":"string","description":"For set_status: the subtask."},` +
			`"status":{"type":"string","enum":["running","finished","failed"],"description":"For set_status."}},` +
			`"required":["op"]}`),
	}
}

// Run performs the operation and returns a short text for the model.
func (s Subtasks) Run(ctx context.Context, args json.RawMessage) (string, error) {
	var a struct {
		Op        string `json:"op"`
		Goal      string `json:"goal"`
		Role      string `json:"role"`
		SubtaskID string `json:"subtask_id"`
		Status    string `json:"status"`
	}
	if err := decode(args, &a); err != nil {
		return "", err
	}
	switch a.Op {
	case "list":
		subs, err := s.Store.Subtasks(ctx, s.Owner, s.FlowID)
		if err != nil {
			return "", err
		}
		lines := make([]string, 0, len(subs))
		for _, sub := range subs {
			lines = append(lines, fmt.Sprintf("%s position=%d role=%s status=%s goal=%s",
				sub.ID, sub.Position, sub.Role, sub.Status, sub.Goal))
		}
		return clip(strings.Join(lines, "\n")), nil
	case "add":
		sub, err := s.Store.AddSubtask(ctx, s.Owner, s.FlowID, a.Goal, a.Role)
		if err != nil {
			return "", err
		}
		return fmt.Sprintf("added subtask %s at position %d", sub.ID, sub.Position), nil
	case "set_status":
		if !contains(subtaskStatuses, a.Status) {
			return "", fmt.Errorf("status must be one of %s", strings.Join(subtaskStatuses, ", "))
		}
		if err := s.Store.MoveSubtask(ctx, s.Owner, a.SubtaskID, flow.Status(a.Status)); err != nil {
			return "", err
		}
		return fmt.Sprintf("subtask %s is now %s", a.SubtaskID, a.Status), nil
	}
	return "", fmt.Errorf("unknown op %q", a.Op)
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}
