package llm

import (
	"context"
	"errors"
	"slices"
	"sync"
)

// ErrScriptExhausted is returned when the mock is called after its script ends.
var ErrScriptExhausted = errors.New("llm: mock script has no responses left")

// Call is one recorded Complete invocation.
type Call struct {
	Messages []Message
	Tools    []ToolSchema
	Model    string
}

// Mock returns scripted responses in order and records every call. Once the
// script runs out it returns ErrScriptExhausted instead of inventing an answer.
type Mock struct {
	mu     sync.Mutex
	script []Response
	calls  []Call
}

var _ Provider = (*Mock)(nil)

func NewMock(script ...Response) *Mock {
	return &Mock{script: script}
}

func (m *Mock) Complete(ctx context.Context, messages []Message, tools []ToolSchema, opts Options) (Response, error) {
	if err := ctx.Err(); err != nil {
		return Response{}, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.calls = append(m.calls, Call{
		Messages: slices.Clone(messages),
		Tools:    slices.Clone(tools),
		Model:    opts.Model,
	})
	if len(m.script) == 0 {
		return Response{}, ErrScriptExhausted
	}
	next := m.script[0]
	m.script = m.script[1:]
	if opts.OnText != nil && next.Content != "" {
		opts.OnText(next.Content)
	}
	return next, nil
}

// Calls returns a copy of every recorded call, in order.
func (m *Mock) Calls() []Call {
	m.mu.Lock()
	defer m.mu.Unlock()
	return slices.Clone(m.calls)
}
