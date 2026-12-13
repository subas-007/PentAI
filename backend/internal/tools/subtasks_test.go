package tools

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"pentagi/backend/internal/flow"
	"pentagi/backend/internal/flowstore"
	"pentagi/backend/internal/store"
	"pentagi/backend/internal/testdb"
)

// flowFor gives a fresh database, a store and one flow owned by a new user.
func flowFor(t *testing.T) (*flowstore.Store, string, string) {
	t.Helper()
	pool := testdb.Fresh(t, store.Up)
	var owner string
	if err := pool.QueryRow(context.Background(),
		`INSERT INTO users (username, password_hash, must_change_password) VALUES ('alice', 'x', false) RETURNING id::text`,
	).Scan(&owner); err != nil {
		t.Fatal(err)
	}
	s := flowstore.New(pool)
	now := time.Now().UTC()
	f, err := s.Create(context.Background(), owner, flowstore.NewFlow{
		Objective:          "Map the lab",
		Scope:              []string{"10.0.0.5"},
		RulesOfEngagement:  "Lab only.",
		EngagementStartsAt: now.Add(-time.Hour),
		EngagementEndsAt:   now.Add(time.Hour),
	}, now)
	if err != nil {
		t.Fatal(err)
	}
	return s, owner, f.ID
}

func TestSubtaskToolPlansTheFlow(t *testing.T) {
	s, owner, flowID := flowFor(t)
	tool := Subtasks{Store: s, Owner: owner, FlowID: flowID}
	ctx := context.Background()

	out, err := tool.Run(ctx, args(t, map[string]any{"op": "add", "goal": "Scan the lab", "role": "pentester"}))
	if err != nil || !strings.Contains(out, "position 0") {
		t.Fatalf("add = %q, %v; want position 0", out, err)
	}
	id := strings.Fields(out)[2]

	listed, err := tool.Run(ctx, args(t, map[string]any{"op": "list"}))
	if err != nil || !strings.Contains(listed, "Scan the lab") || !strings.Contains(listed, id) {
		t.Fatalf("list = %q, %v; want the subtask", listed, err)
	}
	if _, err := tool.Run(ctx, args(t, map[string]any{"op": "set_status", "subtask_id": id, "status": "running"})); err != nil {
		t.Fatalf("created to running = %v", err)
	}
	if _, err := tool.Run(ctx, args(t, map[string]any{"op": "set_status", "subtask_id": id, "status": "running"})); !errors.Is(err, flow.ErrBadTransition) {
		t.Fatalf("running to running = %v, want the store's refusal", err)
	}
}

// The Primary Agent may not set a status the tool does not offer, even one the store allows.
func TestSubtaskToolRefusesStatusesOutsideItsList(t *testing.T) {
	s, owner, flowID := flowFor(t)
	tool := Subtasks{Store: s, Owner: owner, FlowID: flowID}
	out, _ := tool.Run(context.Background(), args(t, map[string]any{"op": "add", "goal": "x", "role": "primary"}))
	id := strings.Fields(out)[2]
	if _, err := tool.Run(context.Background(), args(t, map[string]any{"op": "set_status", "subtask_id": id, "status": "stopped"})); err == nil {
		t.Fatal("a status outside the tool's list was accepted")
	}
	if _, err := tool.Run(context.Background(), args(t, map[string]any{"op": "delete"})); err == nil {
		t.Fatal("an unknown op was accepted")
	}
}

// The tool works only on its own flow, for its own owner. Another user's flow is not found.
func TestSubtaskToolCannotReachAnotherUsersFlow(t *testing.T) {
	s, _, flowID := flowFor(t)
	stranger := Subtasks{Store: s, Owner: "00000000-0000-0000-0000-000000000000", FlowID: flowID}
	if _, err := stranger.Run(context.Background(), args(t, map[string]any{"op": "add", "goal": "x", "role": "primary"})); !errors.Is(err, flowstore.ErrNotFound) {
		t.Fatalf("add to another user's flow = %v, want ErrNotFound", err)
	}
}

// Schema names are what the model calls, so they must be stable and the schemas valid JSON.
func TestToolSchemasAreValidJSON(t *testing.T) {
	schemas := []json.RawMessage{
		Terminal{}.Schema().Parameters,
		File{}.Schema().Parameters,
		AskUser{}.Schema().Parameters,
		Subtasks{}.Schema().Parameters,
	}
	for i, raw := range schemas {
		var v map[string]any
		if err := json.Unmarshal(raw, &v); err != nil {
			t.Errorf("schema %d is not valid JSON: %v", i, err)
		}
	}
}
