package flowstore

import (
	"context"
	"encoding/json"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"pentagi/backend/internal/flow"
	"pentagi/backend/internal/store"
	"pentagi/backend/internal/testdb"
)

// setup gives a fresh database, two users and a store on it.
func setup(t *testing.T) (s *Store, alice, bob string, now time.Time) {
	t.Helper()
	pool := testdb.Fresh(t, store.Up)
	alice = addUser(t, pool, "alice")
	bob = addUser(t, pool, "bob")
	return New(pool), alice, bob, time.Now().UTC()
}

func addUser(t *testing.T, pool *pgxpool.Pool, name string) string {
	t.Helper()
	var id string
	err := pool.QueryRow(context.Background(),
		`INSERT INTO users (username, password_hash, must_change_password) VALUES ($1, 'x', false) RETURNING id::text`,
		name).Scan(&id)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

// input is a valid new flow whose engagement window contains now.
func input(now time.Time) NewFlow {
	return NewFlow{
		Objective:          "Map the lab's exposed services",
		Scope:              []string{"10.0.0.5", "10.0.1.0/24"},
		RulesOfEngagement:  "Lab targets only. No denial of service.",
		EngagementStartsAt: now.Add(-time.Hour),
		EngagementEndsAt:   now.Add(time.Hour),
	}
}

func TestCreateStoresAFlowInCreatedStatusForItsOwner(t *testing.T) {
	s, alice, _, now := setup(t)
	f, err := s.Create(context.Background(), alice, input(now), now)
	if err != nil {
		t.Fatalf("Create = %v", err)
	}
	if f.Status != flow.Created || f.OwnerID != alice || len(f.Scope) != 2 {
		t.Fatalf("flow = %+v, want a created flow owned by alice with its scope", f)
	}
	got, err := s.Get(context.Background(), alice, f.ID)
	if err != nil || got.Objective != "Map the lab's exposed services" {
		t.Fatalf("Get = %+v, %v", got, err)
	}
}

func TestCreateRefusesWhatTheScopeAndWindowForbid(t *testing.T) {
	s, alice, _, now := setup(t)
	cases := map[string]func(*NewFlow){
		"a scope entry that is not a target": func(n *NewFlow) { n.Scope = []string{"host name ok", "0.0.0.0/0"} },
		"an empty scope":                     func(n *NewFlow) { n.Scope = nil },
		"no objective":                       func(n *NewFlow) { n.Objective = "" },
		"no rules of engagement":             func(n *NewFlow) { n.RulesOfEngagement = "" },
		"a window that has not begun":        func(n *NewFlow) { n.EngagementStartsAt = now.Add(time.Hour) },
		"a window that has ended":            func(n *NewFlow) { n.EngagementEndsAt = now.Add(-time.Minute) },
		"a window that ends before it starts": func(n *NewFlow) {
			n.EngagementStartsAt, n.EngagementEndsAt = now.Add(time.Hour), now.Add(-time.Hour)
		},
	}
	for name, change := range cases {
		in := input(now)
		change(&in)
		if _, err := s.Create(context.Background(), alice, in, now); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: Create = %v, want ErrInvalid", name, err)
		}
	}
	var n int
	if err := testdb.Pool(t, testdb.URL(t)).QueryRow(context.Background(), `SELECT count(*) FROM flows`).Scan(&n); err != nil || n != 0 {
		t.Fatalf("flows stored after refusals = %d, %v; want none", n, err)
	}
}

// Another user's flow is not found, rather than forbidden, so its existence is not revealed.
func TestGetDoesNotRevealAnotherUsersFlow(t *testing.T) {
	s, alice, bob, now := setup(t)
	f, err := s.Create(context.Background(), alice, input(now), now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Get(context.Background(), bob, f.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Get by another user = %v, want ErrNotFound", err)
	}
	if err := s.Move(context.Background(), bob, f.ID, flow.Running); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Move by another user = %v, want ErrNotFound", err)
	}
}

func TestMoveFollowsTheStatusTableAndRecordsEachMove(t *testing.T) {
	s, alice, _, now := setup(t)
	ctx := context.Background()
	f, err := s.Create(ctx, alice, input(now), now)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Move(ctx, alice, f.ID, flow.Running); err != nil {
		t.Fatalf("created to running = %v", err)
	}
	if err := s.Move(ctx, alice, f.ID, flow.Finished); err != nil {
		t.Fatalf("running to finished = %v", err)
	}
	if err := s.Move(ctx, alice, f.ID, flow.Running); !errors.Is(err, flow.ErrBadTransition) {
		t.Fatalf("finished to running = %v, want ErrBadTransition", err)
	}
	got, _ := s.Get(ctx, alice, f.ID)
	if got.Status != flow.Finished {
		t.Fatalf("status = %s, want finished: a refused move must not change it", got.Status)
	}
	events, err := s.Events(ctx, alice, f.ID, 0)
	if err != nil || len(events) != 2 || events[0].Kind != "status" {
		t.Fatalf("events = %+v, %v; want one status event per successful move", events, err)
	}
}

// Two moves that race from the same status cannot both succeed.
func TestConcurrentMovesFromTheSameStatusOnlyOneWins(t *testing.T) {
	s, alice, _, now := setup(t)
	ctx := context.Background()
	f, err := s.Create(ctx, alice, input(now), now)
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	results := make(chan error, 2)
	for range 2 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			results <- s.Move(ctx, alice, f.ID, flow.Running)
		}()
	}
	wg.Wait()
	close(results)
	wins := 0
	for err := range results {
		if err == nil {
			wins++
		} else if !errors.Is(err, flow.ErrBadTransition) {
			t.Fatalf("losing move = %v, want ErrBadTransition", err)
		}
	}
	if wins != 1 {
		t.Fatalf("%d moves succeeded from created, want exactly 1", wins)
	}
}

func TestEventsKeepTheirOrderAndResumeAfterAnId(t *testing.T) {
	s, alice, _, now := setup(t)
	ctx := context.Background()
	f, err := s.Create(ctx, alice, input(now), now)
	if err != nil {
		t.Fatal(err)
	}
	first, err := s.Append(ctx, alice, f.ID, nil, "message", map[string]string{"text": "hello"})
	if err != nil {
		t.Fatal(err)
	}
	second, err := s.Append(ctx, alice, f.ID, nil, "tool_call", map[string]any{"tool": "terminal", "n": 2})
	if err != nil {
		t.Fatal(err)
	}
	tail, err := s.Events(ctx, alice, f.ID, first.ID)
	if err != nil || len(tail) != 1 || tail[0].ID != second.ID {
		t.Fatalf("events after the first = %+v, %v; want only the second", tail, err)
	}
	var payload map[string]any
	if err := json.Unmarshal(tail[0].Payload, &payload); err != nil || payload["tool"] != "terminal" {
		t.Fatalf("payload = %s, %v; want it stored as given", tail[0].Payload, err)
	}
}

func TestSubtasksMoveByTheSameRules(t *testing.T) {
	s, alice, bob, now := setup(t)
	ctx := context.Background()
	f, err := s.Create(ctx, alice, input(now), now)
	if err != nil {
		t.Fatal(err)
	}
	a, err := s.AddSubtask(ctx, alice, f.ID, "Scan the lab", "pentester")
	if err != nil || a.Position != 0 {
		t.Fatalf("first subtask = %+v, %v; want position 0", a, err)
	}
	b, err := s.AddSubtask(ctx, alice, f.ID, "Write the summary", "primary")
	if err != nil || b.Position != 1 {
		t.Fatalf("second subtask = %+v, %v; want position 1", b, err)
	}
	if err := s.MoveSubtask(ctx, alice, a.ID, flow.Finished); !errors.Is(err, flow.ErrBadTransition) {
		t.Fatalf("created subtask to finished = %v, want ErrBadTransition", err)
	}
	if err := s.MoveSubtask(ctx, alice, a.ID, flow.Running); err != nil {
		t.Fatalf("created to running = %v", err)
	}
	if err := s.MoveSubtask(ctx, bob, a.ID, flow.Finished); !errors.Is(err, ErrNotFound) {
		t.Fatalf("another user moving the subtask = %v, want ErrNotFound", err)
	}
	if _, err := s.AddSubtask(ctx, alice, f.ID, "A role that does not exist", "coder"); !errors.Is(err, ErrInvalid) {
		t.Fatalf("subtask with a role outside Phase 4 = %v, want ErrInvalid", err)
	}
}

func TestApprovalIsDecidedOnceByTheOwner(t *testing.T) {
	s, alice, bob, now := setup(t)
	ctx := context.Background()
	f, err := s.Create(ctx, alice, input(now), now)
	if err != nil {
		t.Fatal(err)
	}
	sub, err := s.AddSubtask(ctx, alice, f.ID, "Exploit the service", "pentester")
	if err != nil {
		t.Fatal(err)
	}
	ap, err := s.RequestApproval(ctx, alice, f.ID, sub.ID, "terminal", "sqlmap --os-shell -u http://10.0.0.5", 2)
	if err != nil || ap.Status != "pending" {
		t.Fatalf("RequestApproval = %+v, %v; want a pending approval", ap, err)
	}
	if err := s.DecideApproval(ctx, bob, ap.ID, true); !errors.Is(err, ErrNotFound) {
		t.Fatalf("another user deciding = %v, want ErrNotFound", err)
	}
	if err := s.DecideApproval(ctx, alice, ap.ID, true); err != nil {
		t.Fatalf("first decision = %v", err)
	}
	if err := s.DecideApproval(ctx, alice, ap.ID, false); !errors.Is(err, ErrNotPending) {
		t.Fatalf("second decision = %v, want ErrNotPending", err)
	}
	if _, err := s.RequestApproval(ctx, alice, f.ID, sub.ID, "terminal", "x", 7); !errors.Is(err, ErrInvalid) {
		t.Fatalf("tier 7 = %v, want ErrInvalid", err)
	}
}

func TestSubtasksAreListedInPositionOrderForTheOwnerOnly(t *testing.T) {
	s, alice, bob, now := setup(t)
	ctx := context.Background()
	f, err := s.Create(ctx, alice, input(now), now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.AddSubtask(ctx, alice, f.ID, "first", "pentester"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.AddSubtask(ctx, alice, f.ID, "second", "primary"); err != nil {
		t.Fatal(err)
	}
	listed, err := s.Subtasks(ctx, alice, f.ID)
	if err != nil || len(listed) != 2 || listed[0].Goal != "first" || listed[1].Position != 1 {
		t.Fatalf("subtasks = %+v, %v; want both in position order", listed, err)
	}
	other, err := s.Subtasks(ctx, bob, f.ID)
	if err != nil || len(other) != 0 {
		t.Fatalf("another user's subtasks = %+v, %v; want none", other, err)
	}
}

func TestCheckpointsAreKeptPerFlowAndSubtaskForTheOwnerOnly(t *testing.T) {
	s, alice, bob, now := setup(t)
	ctx := context.Background()
	f, err := s.Create(ctx, alice, input(now), now)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := s.FlowCheckpoint(ctx, alice, f.ID); err != nil || got != nil {
		t.Fatalf("checkpoint before any run = %s, %v; want none", got, err)
	}
	if err := s.SaveFlowCheckpoint(ctx, alice, f.ID, []byte(`{"used":1}`)); err != nil {
		t.Fatalf("save = %v", err)
	}
	got, err := s.FlowCheckpoint(ctx, alice, f.ID)
	if err != nil || string(got) != `{"used": 1}` {
		t.Fatalf("checkpoint = %s, %v; want the saved state", got, err)
	}
	if err := s.SaveFlowCheckpoint(ctx, bob, f.ID, []byte(`{}`)); !errors.Is(err, ErrNotFound) {
		t.Fatalf("another user saving = %v, want ErrNotFound", err)
	}

	sub, err := s.AddSubtask(ctx, alice, f.ID, "Scan", "pentester")
	if err != nil {
		t.Fatal(err)
	}
	if err := s.SaveSubtaskCheckpoint(ctx, alice, sub.ID, []byte(`{"used":2}`)); err != nil {
		t.Fatalf("subtask save = %v", err)
	}
	if got, err := s.SubtaskCheckpoint(ctx, bob, sub.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("another user reading a subtask checkpoint = %s, %v; want ErrNotFound", got, err)
	}
	if err := s.SetSubtaskResult(ctx, alice, sub.ID, "port 80 is open"); err != nil {
		t.Fatalf("result = %v", err)
	}
	listed, err := s.Subtasks(ctx, alice, f.ID)
	if err != nil || len(listed) != 1 || listed[0].Result != "port 80 is open" {
		t.Fatalf("subtasks = %+v, %v; want the result listed", listed, err)
	}
}

func TestApprovalsAreReadOnlyToTheirOwner(t *testing.T) {
	s, alice, bob, now := setup(t)
	ctx := context.Background()
	f, err := s.Create(ctx, alice, input(now), now)
	if err != nil {
		t.Fatal(err)
	}
	sub, err := s.AddSubtask(ctx, alice, f.ID, "Exploit", "pentester")
	if err != nil {
		t.Fatal(err)
	}
	ap, err := s.RequestApproval(ctx, alice, f.ID, sub.ID, "terminal", "sqlmap -u x", 2)
	if err != nil {
		t.Fatal(err)
	}
	got, err := s.GetApproval(ctx, alice, ap.ID)
	if err != nil || got.Command != "sqlmap -u x" || got.Tier != 2 {
		t.Fatalf("GetApproval = %+v, %v", got, err)
	}
	if _, err := s.GetApproval(ctx, bob, ap.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("another user reading the approval = %v, want ErrNotFound", err)
	}
}

// A move made against a status the flow no longer has is refused, and nothing changes.
func TestMoveFromOnlyMovesAFlowInTheExpectedStatus(t *testing.T) {
	s, alice, _, now := setup(t)
	ctx := context.Background()
	f, err := s.Create(ctx, alice, input(now), now)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Move(ctx, alice, f.ID, flow.Running); err != nil {
		t.Fatal(err)
	}
	if err := s.MoveFrom(ctx, alice, f.ID, flow.Waiting, flow.Running); !errors.Is(err, ErrStatusChanged) {
		t.Fatalf("MoveFrom(waiting) on a running flow = %v, want ErrStatusChanged", err)
	}
	got, _ := s.Get(ctx, alice, f.ID)
	if got.Status != flow.Running {
		t.Fatalf("status = %s, want running: a refused compare-and-set must change nothing", got.Status)
	}
}

func TestListShowsOnlyTheOwnersFlowsNewestFirst(t *testing.T) {
	s, alice, bob, now := setup(t)
	ctx := context.Background()
	first, err := s.Create(ctx, alice, input(now), now)
	if err != nil {
		t.Fatal(err)
	}
	second, err := s.Create(ctx, alice, input(now), now.Add(time.Second))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Create(ctx, bob, input(now), now); err != nil {
		t.Fatal(err)
	}
	listed, err := s.List(ctx, alice)
	if err != nil || len(listed) != 2 {
		t.Fatalf("alice's flows = %d, %v; want her two and not bob's", len(listed), err)
	}
	if listed[0].ID != second.ID || listed[1].ID != first.ID {
		t.Errorf("order = %s, %s; want newest first", listed[0].ID, listed[1].ID)
	}
}
