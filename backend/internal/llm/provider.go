// Package llm is the provider-agnostic model interface (spec §9). Agents call
// Provider.Complete; each adapter translates to one vendor API. The OpenAI-
// compatible adapter is in openai.go; the scripted mock serves the tests.
package llm

import (
	"context"
	"encoding/json"
)

type Role string

const (
	RoleUser      Role = "user"
	RoleAssistant Role = "assistant"
	RoleTool      Role = "tool"
)

type Message struct {
	Role       Role
	Content    string
	ToolCalls  []ToolCall // set on assistant messages that requested tools
	ToolCallID string     // set on tool messages that answer a call
}

// ToolSchema describes one callable tool. Parameters is a JSON Schema object.
type ToolSchema struct {
	Name        string
	Description string
	Parameters  json.RawMessage
}

type ToolCall struct {
	ID   string
	Name string
	Args json.RawMessage
}

type StopReason string

const (
	StopEnd       StopReason = "stop"
	StopToolCalls StopReason = "tool_calls"
	StopLength    StopReason = "length"
	StopError     StopReason = "error"
)

type Response struct {
	Content    string
	ToolCalls  []ToolCall
	StopReason StopReason
}

// Options controls one call. OnText, when set, receives each text fragment as
// the model writes it; the complete reply still comes back in Response.
type Options struct {
	Model  string
	OnText func(delta string)
}

// Provider is the one call every model adapter implements.
type Provider interface {
	Complete(ctx context.Context, messages []Message, tools []ToolSchema, opts Options) (Response, error)
}
