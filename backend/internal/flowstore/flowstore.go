// Package flowstore keeps flows, their subtasks, their event stream and their approvals in
// the database (spec §8, §13). Every query checks the owner in the same statement that reads
// or writes, so a user can never reach another user's flow. A flow another user owns is not
// found, rather than forbidden, so its existence is not revealed.
package flowstore

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"pentagi/backend/internal/flow"
	"pentagi/backend/internal/scope"
)

var (
	// ErrNotFound means no flow, subtask or approval matches for this owner.
	ErrNotFound = errors.New("flowstore: not found")
	// ErrInvalid means the input breaks a rule. The error text says which.
	ErrInvalid = errors.New("flowstore: invalid input")
	// ErrNotPending means an approval was already decided.
	ErrNotPending = errors.New("flowstore: approval is already decided")
)

// maxEventsPage bounds one read of the event stream.
const maxEventsPage = 500

// maxListPage bounds one list of flows.
const maxListPage = 100

// subtaskRoles are the roles Phase 4 runs. The others arrive with their tools.
var subtaskRoles = []string{"primary", "pentester"}

var uuidText = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// Store is the flow database. It is safe for concurrent use.
type Store struct {
	pool *pgxpool.Pool
}

// New returns a Store on pool.
func New(pool *pgxpool.Pool) *Store {
	return &Store{pool: pool}
}

// NewFlow is what a user submits to create a flow. The engagement window and the rules of
// engagement are required (spec §12).
type NewFlow struct {
	Objective          string
	Scope              []string
	RulesOfEngagement  string
	EngagementStartsAt time.Time
	EngagementEndsAt   time.Time
}

// Flow is a stored flow. Its JSON form is what the API returns.
type Flow struct {
	ID                 string      `json:"id"`
	OwnerID            string      `json:"-"`
	Objective          string      `json:"objective"`
	Scope              []string    `json:"scope"`
	RulesOfEngagement  string      `json:"rules_of_engagement"`
	EngagementStartsAt time.Time   `json:"engagement_starts_at"`
	EngagementEndsAt   time.Time   `json:"engagement_ends_at"`
	Status             flow.Status `json:"status"`
	CreatedAt          time.Time   `json:"created_at"`
	UpdatedAt          time.Time   `json:"updated_at"`
}

// Subtask is one step of a flow's plan.
type Subtask struct {
	ID       string      `json:"id"`
	FlowID   string      `json:"flow_id"`
	Position int         `json:"position"`
	Goal     string      `json:"goal"`
	Role     string      `json:"role"`
	Status   flow.Status `json:"status"`
	Result   string      `json:"result"`
}

// Event is one entry of a flow's event stream. IDs only grow, so a reader resumes after the
// last ID it saw.
type Event struct {
	ID         int64
	SubtaskID  *string
	Kind       string
	Payload    json.RawMessage
	OccurredAt time.Time
}

// Approval is a tool call that waits for a person's decision.
type Approval struct {
	ID        string
	FlowID    string
	SubtaskID string
	Tool      string
	Command   string
	Tier      int
	Status    string
}

// Create stores a new flow for owner, in the created status. The scope must parse, the
// objective and the rules of engagement must be present, and now must fall inside the
// engagement window. Anything else is refused before the database sees it.
func (s *Store) Create(ctx context.Context, owner string, in NewFlow, now time.Time) (Flow, error) {
	if err := validateNewFlow(in, now); err != nil {
		return Flow{}, err
	}
	scopeJSON, err := json.Marshal(in.Scope)
	if err != nil {
		return Flow{}, err
	}
	var f Flow
	err = s.pool.QueryRow(ctx, `
		INSERT INTO flows (owner_id, objective, scope, rules_of_engagement,
		                   engagement_starts_at, engagement_ends_at,
		                   acknowledged_by, acknowledged_at, status)
		VALUES ($1, $2, $3, $4, $5, $6, $1, $7, 'created')
		RETURNING id::text, owner_id::text, objective, rules_of_engagement,
		          engagement_starts_at, engagement_ends_at, status, created_at, updated_at`,
		owner, in.Objective, string(scopeJSON), in.RulesOfEngagement,
		in.EngagementStartsAt, in.EngagementEndsAt, now,
	).Scan(&f.ID, &f.OwnerID, &f.Objective, &f.RulesOfEngagement,
		&f.EngagementStartsAt, &f.EngagementEndsAt, &f.Status, &f.CreatedAt, &f.UpdatedAt)
	if err != nil {
		return Flow{}, fmt.Errorf("flowstore: create flow: %w", err)
	}
	f.Scope = in.Scope
	return f, nil
}

// validateNewFlow checks the rules a database check cannot: the scope must parse, and now
// must sit inside the engagement window.
func validateNewFlow(in NewFlow, now time.Time) error {
	switch {
	case utf8.RuneCountInString(in.Objective) < 1 || utf8.RuneCountInString(in.Objective) > 4000:
		return fmt.Errorf("%w: the objective must be 1 to 4000 characters", ErrInvalid)
	case utf8.RuneCountInString(in.RulesOfEngagement) < 1 || utf8.RuneCountInString(in.RulesOfEngagement) > 8000:
		return fmt.Errorf("%w: the rules of engagement must be 1 to 8000 characters", ErrInvalid)
	case len(in.Scope) == 0:
		return fmt.Errorf("%w: a flow needs at least one scope entry", ErrInvalid)
	case !in.EngagementEndsAt.After(in.EngagementStartsAt):
		return fmt.Errorf("%w: the engagement window must end after it starts", ErrInvalid)
	case now.Before(in.EngagementStartsAt) || !now.Before(in.EngagementEndsAt):
		return fmt.Errorf("%w: the engagement window does not include now", ErrInvalid)
	}
	if _, err := scope.Parse(in.Scope); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	return nil
}

// Get returns owner's flow with the given ID.
func (s *Store) Get(ctx context.Context, owner, id string) (Flow, error) {
	if !uuidText.MatchString(id) {
		return Flow{}, ErrNotFound
	}
	var f Flow
	var scopeJSON []byte
	err := s.pool.QueryRow(ctx, `
		SELECT id::text, owner_id::text, objective, scope, rules_of_engagement,
		       engagement_starts_at, engagement_ends_at, status, created_at, updated_at
		FROM flows WHERE id = $1 AND owner_id = $2`, id, owner,
	).Scan(&f.ID, &f.OwnerID, &f.Objective, &scopeJSON, &f.RulesOfEngagement,
		&f.EngagementStartsAt, &f.EngagementEndsAt, &f.Status, &f.CreatedAt, &f.UpdatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return Flow{}, ErrNotFound
	}
	if err != nil {
		return Flow{}, fmt.Errorf("flowstore: read flow: %w", err)
	}
	if err := json.Unmarshal(scopeJSON, &f.Scope); err != nil {
		return Flow{}, fmt.Errorf("flowstore: read scope: %w", err)
	}
	return f, nil
}

// Move changes a flow's status. The move is checked against the status table, and the row is
// locked while it is checked, so two moves that race cannot both succeed. The move is
// recorded in the event stream in the same transaction.
func (s *Store) Move(ctx context.Context, owner, id string, to flow.Status) error {
	if !uuidText.MatchString(id) {
		return ErrNotFound
	}
	return s.inTx(ctx, func(tx pgx.Tx) error {
		var from flow.Status
		err := tx.QueryRow(ctx,
			`SELECT status FROM flows WHERE id = $1 AND owner_id = $2 FOR UPDATE`, id, owner,
		).Scan(&from)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return fmt.Errorf("flowstore: lock flow: %w", err)
		}
		if err := flow.Check(from, to); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx,
			`UPDATE flows SET status = $2, updated_at = now() WHERE id = $1`, id, to); err != nil {
			return fmt.Errorf("flowstore: update flow: %w", err)
		}
		return appendEvent(ctx, tx, id, nil, "status", map[string]string{"from": string(from), "to": string(to)})
	})
}

// AddSubtask appends a subtask to owner's flow. Its position follows the last one. The flow
// row is locked, so two subtasks added at once cannot take the same position.
func (s *Store) AddSubtask(ctx context.Context, owner, flowID, goal, role string) (Subtask, error) {
	if !uuidText.MatchString(flowID) {
		return Subtask{}, ErrNotFound
	}
	if n := utf8.RuneCountInString(goal); n < 1 || n > 2000 {
		return Subtask{}, fmt.Errorf("%w: a subtask goal must be 1 to 2000 characters", ErrInvalid)
	}
	if !contains(subtaskRoles, role) {
		return Subtask{}, fmt.Errorf("%w: role %q is not available in this phase", ErrInvalid, role)
	}
	var sub Subtask
	err := s.inTx(ctx, func(tx pgx.Tx) error {
		var locked string
		err := tx.QueryRow(ctx,
			`SELECT id::text FROM flows WHERE id = $1 AND owner_id = $2 FOR UPDATE`, flowID, owner,
		).Scan(&locked)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return fmt.Errorf("flowstore: lock flow: %w", err)
		}
		return tx.QueryRow(ctx, `
			INSERT INTO subtasks (flow_id, position, goal, role, status)
			VALUES ($1, (SELECT COALESCE(MAX(position) + 1, 0) FROM subtasks WHERE flow_id = $1), $2, $3, 'created')
			RETURNING id::text, flow_id::text, position, goal, role, status`,
			flowID, goal, role,
		).Scan(&sub.ID, &sub.FlowID, &sub.Position, &sub.Goal, &sub.Role, &sub.Status)
	})
	return sub, err
}

// MoveSubtask changes a subtask's status by the same table as a flow's. Only the owner of the
// subtask's flow may move it.
func (s *Store) MoveSubtask(ctx context.Context, owner, subtaskID string, to flow.Status) error {
	if !uuidText.MatchString(subtaskID) {
		return ErrNotFound
	}
	return s.inTx(ctx, func(tx pgx.Tx) error {
		var flowID string
		var from flow.Status
		err := tx.QueryRow(ctx, `
			SELECT s.flow_id::text, s.status
			FROM subtasks s JOIN flows f ON f.id = s.flow_id
			WHERE s.id = $1 AND f.owner_id = $2
			FOR UPDATE OF s`, subtaskID, owner,
		).Scan(&flowID, &from)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return fmt.Errorf("flowstore: lock subtask: %w", err)
		}
		if err := flow.Check(from, to); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx,
			`UPDATE subtasks SET status = $2, updated_at = now() WHERE id = $1`, subtaskID, to); err != nil {
			return fmt.Errorf("flowstore: update subtask: %w", err)
		}
		return appendEvent(ctx, tx, flowID, &subtaskID, "subtask_status",
			map[string]string{"from": string(from), "to": string(to)})
	})
}

// Append adds one entry to owner's flow's event stream. The owner check and the insert are a
// single statement, so an event cannot land on a flow the owner does not hold.
func (s *Store) Append(ctx context.Context, owner, flowID string, subtaskID *string, kind string, payload any) (Event, error) {
	if !uuidText.MatchString(flowID) {
		return Event{}, ErrNotFound
	}
	if n := utf8.RuneCountInString(kind); n < 1 || n > 64 {
		return Event{}, fmt.Errorf("%w: an event kind must be 1 to 64 characters", ErrInvalid)
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return Event{}, fmt.Errorf("%w: payload: %v", ErrInvalid, err)
	}
	var ev Event
	err = s.pool.QueryRow(ctx, `
		INSERT INTO flow_events (flow_id, subtask_id, kind, payload)
		SELECT f.id, $3, $4, $5::jsonb FROM flows f WHERE f.id = $1 AND f.owner_id = $2
		RETURNING id, subtask_id::text, kind, payload, occurred_at`,
		flowID, owner, subtaskID, kind, string(raw),
	).Scan(&ev.ID, &ev.SubtaskID, &ev.Kind, &ev.Payload, &ev.OccurredAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return Event{}, ErrNotFound
	}
	if err != nil {
		return Event{}, fmt.Errorf("flowstore: append event: %w", err)
	}
	return ev, nil
}

// Events returns up to maxEventsPage entries of owner's flow's event stream with IDs after
// the given one, in order.
func (s *Store) Events(ctx context.Context, owner, flowID string, after int64) ([]Event, error) {
	if !uuidText.MatchString(flowID) {
		return nil, ErrNotFound
	}
	rows, err := s.pool.Query(ctx, `
		SELECT e.id, e.subtask_id::text, e.kind, e.payload, e.occurred_at
		FROM flow_events e JOIN flows f ON f.id = e.flow_id
		WHERE e.flow_id = $1 AND f.owner_id = $2 AND e.id > $3
		ORDER BY e.id LIMIT $4`, flowID, owner, after, maxEventsPage)
	if err != nil {
		return nil, fmt.Errorf("flowstore: read events: %w", err)
	}
	defer rows.Close()
	var out []Event
	for rows.Next() {
		var ev Event
		if err := rows.Scan(&ev.ID, &ev.SubtaskID, &ev.Kind, &ev.Payload, &ev.OccurredAt); err != nil {
			return nil, fmt.Errorf("flowstore: scan event: %w", err)
		}
		out = append(out, ev)
	}
	return out, rows.Err()
}

// RequestApproval records a tool call that needs a decision. It is pending until the owner
// decides it. Tiers run from 0 to 3, as spec §7 defines them.
func (s *Store) RequestApproval(ctx context.Context, owner, flowID, subtaskID, tool, command string, tier int) (Approval, error) {
	if !uuidText.MatchString(flowID) || !uuidText.MatchString(subtaskID) {
		return Approval{}, ErrNotFound
	}
	switch {
	case tier < 0 || tier > 3:
		return Approval{}, fmt.Errorf("%w: a risk tier runs from 0 to 3", ErrInvalid)
	case utf8.RuneCountInString(tool) < 1 || utf8.RuneCountInString(tool) > 64:
		return Approval{}, fmt.Errorf("%w: a tool name must be 1 to 64 characters", ErrInvalid)
	case utf8.RuneCountInString(command) > 8000:
		return Approval{}, fmt.Errorf("%w: a command must be at most 8000 characters", ErrInvalid)
	}
	var ap Approval
	err := s.inTx(ctx, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `
			INSERT INTO approvals (flow_id, subtask_id, tool, command, tier, status)
			SELECT f.id, s.id, $3, $4, $5, 'pending'
			FROM flows f JOIN subtasks s ON s.flow_id = f.id
			WHERE f.id = $1 AND f.owner_id = $2 AND s.id = $6
			RETURNING id::text, flow_id::text, subtask_id::text, tool, command, tier, status`,
			flowID, owner, tool, command, tier, subtaskID,
		).Scan(&ap.ID, &ap.FlowID, &ap.SubtaskID, &ap.Tool, &ap.Command, &ap.Tier, &ap.Status)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return fmt.Errorf("flowstore: request approval: %w", err)
		}
		return appendEvent(ctx, tx, flowID, &subtaskID, "approval_requested",
			map[string]any{"approval": ap.ID, "tool": tool, "tier": tier})
	})
	return ap, err
}

// DecideApproval approves or denies a pending approval. A decided approval cannot change.
func (s *Store) DecideApproval(ctx context.Context, owner, approvalID string, approve bool) error {
	if !uuidText.MatchString(approvalID) {
		return ErrNotFound
	}
	verdict := "denied"
	if approve {
		verdict = "approved"
	}
	return s.inTx(ctx, func(tx pgx.Tx) error {
		var flowID string
		var subtaskID *string
		var status string
		err := tx.QueryRow(ctx, `
			SELECT a.flow_id::text, a.subtask_id::text, a.status
			FROM approvals a JOIN flows f ON f.id = a.flow_id
			WHERE a.id = $1 AND f.owner_id = $2
			FOR UPDATE OF a`, approvalID, owner,
		).Scan(&flowID, &subtaskID, &status)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return fmt.Errorf("flowstore: lock approval: %w", err)
		}
		if status != "pending" {
			return ErrNotPending
		}
		if _, err := tx.Exec(ctx, `
			UPDATE approvals SET status = $2, decided_by = $3, decided_at = now()
			WHERE id = $1`, approvalID, verdict, owner); err != nil {
			return fmt.Errorf("flowstore: decide approval: %w", err)
		}
		return appendEvent(ctx, tx, flowID, subtaskID, "approval_decided",
			map[string]string{"approval": approvalID, "verdict": verdict})
	})
}

// appendEvent adds one event inside tx. The caller has already checked the owner.
func appendEvent(ctx context.Context, tx pgx.Tx, flowID string, subtaskID *string, kind string, payload any) error {
	raw, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	_, err = tx.Exec(ctx,
		`INSERT INTO flow_events (flow_id, subtask_id, kind, payload) VALUES ($1, $2, $3, $4::jsonb)`,
		flowID, subtaskID, kind, string(raw))
	if err != nil {
		return fmt.Errorf("flowstore: record event: %w", err)
	}
	return nil
}

// inTx runs fn in a transaction. The transaction commits only if fn succeeds.
func (s *Store) inTx(ctx context.Context, fn func(pgx.Tx) error) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("flowstore: begin: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err := fn(tx); err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("flowstore: commit: %w", err)
	}
	return nil
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

// Subtasks returns owner's flow's subtasks in position order.
func (s *Store) Subtasks(ctx context.Context, owner, flowID string) ([]Subtask, error) {
	if !uuidText.MatchString(flowID) {
		return nil, ErrNotFound
	}
	rows, err := s.pool.Query(ctx, `
		SELECT s.id::text, s.flow_id::text, s.position, s.goal, s.role, s.status, COALESCE(s.result, '')
		FROM subtasks s JOIN flows f ON f.id = s.flow_id
		WHERE s.flow_id = $1 AND f.owner_id = $2
		ORDER BY s.position`, flowID, owner)
	if err != nil {
		return nil, fmt.Errorf("flowstore: read subtasks: %w", err)
	}
	defer rows.Close()
	out := []Subtask{}
	for rows.Next() {
		var sub Subtask
		if err := rows.Scan(&sub.ID, &sub.FlowID, &sub.Position, &sub.Goal, &sub.Role, &sub.Status, &sub.Result); err != nil {
			return nil, fmt.Errorf("flowstore: scan subtask: %w", err)
		}
		out = append(out, sub)
	}
	return out, rows.Err()
}

// SaveFlowCheckpoint stores the primary run's state for owner's flow, replacing the last one.
func (s *Store) SaveFlowCheckpoint(ctx context.Context, owner, flowID string, data []byte) error {
	if !uuidText.MatchString(flowID) {
		return ErrNotFound
	}
	tag, err := s.pool.Exec(ctx,
		`UPDATE flows SET checkpoint = $3::jsonb, updated_at = now() WHERE id = $1 AND owner_id = $2`,
		flowID, owner, string(data))
	if err != nil {
		return fmt.Errorf("flowstore: save flow checkpoint: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

// FlowCheckpoint returns the primary run's state for owner's flow, or nil before the run starts.
func (s *Store) FlowCheckpoint(ctx context.Context, owner, flowID string) ([]byte, error) {
	if !uuidText.MatchString(flowID) {
		return nil, ErrNotFound
	}
	var data []byte
	err := s.pool.QueryRow(ctx,
		`SELECT checkpoint FROM flows WHERE id = $1 AND owner_id = $2`, flowID, owner).Scan(&data)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("flowstore: read flow checkpoint: %w", err)
	}
	return data, nil
}

// SaveSubtaskCheckpoint stores a subtask's run state for the owner of its flow.
func (s *Store) SaveSubtaskCheckpoint(ctx context.Context, owner, subtaskID string, data []byte) error {
	if !uuidText.MatchString(subtaskID) {
		return ErrNotFound
	}
	tag, err := s.pool.Exec(ctx, `
		UPDATE subtasks s SET checkpoint = $3::jsonb, updated_at = now()
		FROM flows f WHERE s.id = $1 AND f.id = s.flow_id AND f.owner_id = $2`,
		subtaskID, owner, string(data))
	if err != nil {
		return fmt.Errorf("flowstore: save subtask checkpoint: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

// SubtaskCheckpoint returns a subtask's run state, or nil before it starts.
func (s *Store) SubtaskCheckpoint(ctx context.Context, owner, subtaskID string) ([]byte, error) {
	if !uuidText.MatchString(subtaskID) {
		return nil, ErrNotFound
	}
	var data []byte
	err := s.pool.QueryRow(ctx, `
		SELECT s.checkpoint FROM subtasks s JOIN flows f ON f.id = s.flow_id
		WHERE s.id = $1 AND f.owner_id = $2`, subtaskID, owner).Scan(&data)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("flowstore: read subtask checkpoint: %w", err)
	}
	return data, nil
}

// SetSubtaskResult records a subtask's final answer. The text is capped to what the column holds.
func (s *Store) SetSubtaskResult(ctx context.Context, owner, subtaskID, result string) error {
	if !uuidText.MatchString(subtaskID) {
		return ErrNotFound
	}
	if utf8.RuneCountInString(result) > 8000 {
		return fmt.Errorf("%w: a subtask result must be at most 8000 characters", ErrInvalid)
	}
	tag, err := s.pool.Exec(ctx, `
		UPDATE subtasks s SET result = $3, updated_at = now()
		FROM flows f WHERE s.id = $1 AND f.id = s.flow_id AND f.owner_id = $2`,
		subtaskID, owner, result)
	if err != nil {
		return fmt.Errorf("flowstore: set subtask result: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

// GetApproval returns owner's approval with the given ID.
func (s *Store) GetApproval(ctx context.Context, owner, id string) (Approval, error) {
	if !uuidText.MatchString(id) {
		return Approval{}, ErrNotFound
	}
	var ap Approval
	err := s.pool.QueryRow(ctx, `
		SELECT a.id::text, a.flow_id::text, a.subtask_id::text, a.tool, a.command, a.tier, a.status
		FROM approvals a JOIN flows f ON f.id = a.flow_id
		WHERE a.id = $1 AND f.owner_id = $2`, id, owner,
	).Scan(&ap.ID, &ap.FlowID, &ap.SubtaskID, &ap.Tool, &ap.Command, &ap.Tier, &ap.Status)
	if errors.Is(err, pgx.ErrNoRows) {
		return Approval{}, ErrNotFound
	}
	if err != nil {
		return Approval{}, fmt.Errorf("flowstore: read approval: %w", err)
	}
	return ap, nil
}

// ErrStatusChanged means a flow was not in the status a caller expected, so the move was
// not made. The caller decides again from the flow's current status.
var ErrStatusChanged = errors.New("flowstore: flow status changed")

// MoveFrom moves a flow from one status to another only if it is in that status now. It is a
// compare-and-set, so a decision made against a waiting flow cannot resume a flow that was
// stopped in the meantime.
func (s *Store) MoveFrom(ctx context.Context, owner, id string, from, to flow.Status) error {
	if !uuidText.MatchString(id) {
		return ErrNotFound
	}
	return s.inTx(ctx, func(tx pgx.Tx) error {
		var current flow.Status
		err := tx.QueryRow(ctx,
			`SELECT status FROM flows WHERE id = $1 AND owner_id = $2 FOR UPDATE`, id, owner,
		).Scan(&current)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return fmt.Errorf("flowstore: lock flow: %w", err)
		}
		if current != from {
			return ErrStatusChanged
		}
		if err := flow.Check(from, to); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx,
			`UPDATE flows SET status = $2, updated_at = now() WHERE id = $1`, id, to); err != nil {
			return fmt.Errorf("flowstore: update flow: %w", err)
		}
		return appendEvent(ctx, tx, id, nil, "status", map[string]string{"from": string(from), "to": string(to)})
	})
}

// List returns owner's flows, newest first, up to maxListPage of them.
func (s *Store) List(ctx context.Context, owner string) ([]Flow, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT id::text, owner_id::text, objective, scope, rules_of_engagement,
		       engagement_starts_at, engagement_ends_at, status, created_at, updated_at
		FROM flows WHERE owner_id = $1
		ORDER BY created_at DESC, id LIMIT $2`, owner, maxListPage)
	if err != nil {
		return nil, fmt.Errorf("flowstore: list flows: %w", err)
	}
	defer rows.Close()
	out := []Flow{}
	for rows.Next() {
		var f Flow
		var scopeJSON []byte
		if err := rows.Scan(&f.ID, &f.OwnerID, &f.Objective, &scopeJSON, &f.RulesOfEngagement,
			&f.EngagementStartsAt, &f.EngagementEndsAt, &f.Status, &f.CreatedAt, &f.UpdatedAt); err != nil {
			return nil, fmt.Errorf("flowstore: scan flow: %w", err)
		}
		if err := json.Unmarshal(scopeJSON, &f.Scope); err != nil {
			return nil, fmt.Errorf("flowstore: read scope: %w", err)
		}
		out = append(out, f)
	}
	return out, rows.Err()
}
