package llm

import (
	"context"
	"errors"
	"testing"
)

func TestMockReturnsScriptInOrder(t *testing.T) {
	m := NewMock(
		Response{StopReason: StopToolCalls},
		Response{StopReason: StopEnd, Content: "done"},
	)
	first, err := m.Complete(context.Background(), nil, nil, Options{Model: "mock"})
	if err != nil || first.StopReason != StopToolCalls {
		t.Fatalf("first = %+v, err = %v; want tool_calls", first, err)
	}
	second, err := m.Complete(context.Background(), nil, nil, Options{Model: "mock"})
	if err != nil || second.Content != "done" {
		t.Fatalf("second = %+v, err = %v; want content done", second, err)
	}
}

func TestMockFailsWhenScriptExhausted(t *testing.T) {
	m := NewMock()
	_, err := m.Complete(context.Background(), nil, nil, Options{Model: "mock"})
	if !errors.Is(err, ErrScriptExhausted) {
		t.Fatalf("err = %v, want ErrScriptExhausted", err)
	}
}

func TestMockRecordsCallsAndHonoursCancellation(t *testing.T) {
	m := NewMock(Response{StopReason: StopEnd})
	msgs := []Message{{Role: RoleUser, Content: "hi"}}
	if _, err := m.Complete(context.Background(), msgs, nil, Options{Model: "model-a"}); err != nil {
		t.Fatal(err)
	}
	calls := m.Calls()
	if len(calls) != 1 || calls[0].Model != "model-a" || calls[0].Messages[0].Content != "hi" {
		t.Fatalf("recorded calls = %+v", calls)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := m.Complete(ctx, nil, nil, Options{Model: "model-a"}); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled err = %v, want context.Canceled", err)
	}
}
