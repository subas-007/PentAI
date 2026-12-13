package tools

import (
	"context"
	"encoding/json"
	"errors"

	"pentagi/backend/internal/llm"
)

// ErrNotRunnable means ask_user was run without a person's answer. Its calls are always held
// by the gate, and the answer is settled as their result, so this should not happen.
var ErrNotRunnable = errors.New("tools: ask_user is answered by the operator, not run")

// AskUser asks the person a question. The gate holds every question until it is answered.
type AskUser struct{}

// Schema is the tool's name and arguments as the model sees them.
func (AskUser) Schema() llm.ToolSchema {
	return llm.ToolSchema{
		Name:        "ask_user",
		Description: "Ask the person running the flow a question, and wait for the answer.",
		Parameters: json.RawMessage(`{"type":"object","properties":{` +
			`"question":{"type":"string","description":"The question, in plain words."}},"required":["question"]}`),
	}
}

// Run refuses: an answer arrives from the person, never from the tool.
func (AskUser) Run(context.Context, json.RawMessage) (string, error) {
	return "", ErrNotRunnable
}
