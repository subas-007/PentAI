// Package engine runs flows (spec §8). It opens a flow's sandbox, runs the Primary Agent,
// runs each subtask the Primary Agent planned as a Pentester run, and pauses where the risk
// gate asks for a person. Each pause and each resume goes through checkpoints in the store,
// so a flow waiting for a person has no goroutine and survives a request boundary.
package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"
	"unicode/utf8"

	"pentagi/backend/internal/agent"
	"pentagi/backend/internal/flow"
	"pentagi/backend/internal/flowstore"
	"pentagi/backend/internal/llm"
	"pentagi/backend/internal/risk"
	"pentagi/backend/internal/sandbox"
	"pentagi/backend/internal/tools"
)

var (
	// ErrNotStartable means the flow's status does not allow it to start.
	ErrNotStartable = errors.New("engine: flow cannot be started from its status")
	// ErrNotStoppable means the flow is not running or waiting, so there is nothing to stop.
	ErrNotStoppable = errors.New("engine: flow cannot be stopped from its status")
	// ErrNotWaiting means the flow is not waiting for a person.
	ErrNotWaiting = errors.New("engine: flow is not waiting for a person")
	// ErrNoQuestion means the flow is waiting, but not on a question.
	ErrNoQuestion = errors.New("engine: flow is not waiting on a question")
	// ErrOutsideWindow means the engagement window does not include now. Nothing runs outside it.
	ErrOutsideWindow = errors.New("engine: the engagement window does not include now")
)

const (
	// stopWait bounds how long a stop waits for the run to end.
	stopWait = 30 * time.Second
	// maxResultRunes is the most a subtask result may hold, as the store allows.
	maxResultRunes = 8000
)

// Opener opens the sandbox one flow runs in, for the flow's scope. The returned function
// closes it.
type Opener func(ctx context.Context, flowID string, scope []string) (sandbox.Sandbox, func(context.Context) error, error)

// flowCheckpoint is the primary run's state, whether its planning is done, and whether its
// question has been put to the person.
type flowCheckpoint struct {
	Primary     agent.State `json:"primary"`
	PrimaryDone bool        `json:"primary_done"`
	Asked       bool        `json:"asked,omitempty"`
}

// subtaskCheckpoint is a pentester run's state and the approval it waits on, if any.
type subtaskCheckpoint struct {
	State      agent.State `json:"state"`
	ApprovalID string      `json:"approval_id,omitempty"`
}

// Engine runs flows. An active flow has one goroutine. A flow that waits for a person has none.
type Engine struct {
	store *flowstore.Store
	llm   llm.Provider
	model func(role string) string
	open  Opener

	mu       sync.Mutex
	sessions map[string]*session
	active   map[string]*runner
}

// session is a flow's open sandbox, kept across pauses.
type session struct {
	sb    sandbox.Sandbox
	close func(context.Context) error
}

// runner is the goroutine that drives one flow.
type runner struct {
	cancel context.CancelFunc
	done   chan struct{}
}

// New returns an engine. model names the model each role runs on.
func New(store *flowstore.Store, provider llm.Provider, model func(role string) string, open Opener) *Engine {
	return &Engine{
		store:    store,
		llm:      provider,
		model:    model,
		open:     open,
		sessions: map[string]*session{},
		active:   map[string]*runner{},
	}
}

// Start begins a created flow, or resumes a stopped one. It returns once the flow is running;
// the run continues in the background.
func (e *Engine) Start(ctx context.Context, owner, flowID string) error {
	f, err := e.store.Get(ctx, owner, flowID)
	if err != nil {
		return err
	}
	if f.Status != flow.Created && f.Status != flow.Stopped {
		return ErrNotStartable
	}
	if !inWindow(f, time.Now()) {
		return ErrOutsideWindow
	}
	if err := e.store.Move(ctx, owner, flowID, flow.Running); err != nil {
		return err
	}
	e.launch(owner, flowID)
	return nil
}

// Stop ends a running or waiting flow. Its approvals and checkpoints are kept, so Start resumes
// it. The run is stopped first, so no tool is still running when the flow reports stopped.
func (e *Engine) Stop(ctx context.Context, owner, flowID string) error {
	f, err := e.store.Get(ctx, owner, flowID)
	if err != nil {
		return err
	}
	if f.Status != flow.Running && f.Status != flow.Waiting {
		return ErrNotStoppable
	}
	e.cancelRun(flowID)
	if err := e.store.Move(ctx, owner, flowID, flow.Stopped); err != nil {
		return err
	}
	e.closeSession(flowID)
	return nil
}

// Decide approves or denies a pending approval. Approving runs the held command. Denying tells
// the pentester the operator refused it, and nothing runs.
func (e *Engine) Decide(ctx context.Context, owner, approvalID string, approve bool) error {
	ap, err := e.store.GetApproval(ctx, owner, approvalID)
	if err != nil {
		return err
	}
	if ap.Status != "pending" {
		return flowstore.ErrNotPending
	}
	f, err := e.store.Get(ctx, owner, ap.FlowID)
	if err != nil {
		return err
	}
	if f.Status != flow.Waiting {
		return ErrNotWaiting
	}
	if err := e.store.DecideApproval(ctx, owner, approvalID, approve); err != nil {
		return err
	}
	sc, err := e.loadSubtask(ctx, owner, ap.SubtaskID)
	if err != nil {
		return err
	}
	if approve {
		sc.State, err = agent.Release(sc.State)
	} else {
		sc.State, err = agent.Settle(sc.State, "denied by the operator")
	}
	if err != nil {
		return err
	}
	sc.ApprovalID = ""
	if err := e.saveSubtask(ctx, owner, ap.SubtaskID, sc); err != nil {
		return err
	}
	if err := e.resume(ctx, owner, ap.FlowID); err != nil {
		return err
	}
	e.launch(owner, ap.FlowID)
	return nil
}

// Answer gives the person's answer to the question a waiting flow asked, and resumes it.
func (e *Engine) Answer(ctx context.Context, owner, flowID, text string) error {
	f, err := e.store.Get(ctx, owner, flowID)
	if err != nil {
		return err
	}
	if f.Status != flow.Waiting {
		return ErrNotWaiting
	}
	cp, err := e.loadFlow(ctx, owner, flowID)
	if err != nil {
		return err
	}
	if !cp.Asked || !cp.Primary.Held || len(cp.Primary.Queue) == 0 || cp.Primary.Queue[0].Name != "ask_user" {
		return ErrNoQuestion
	}
	if cp.Primary, err = agent.Settle(cp.Primary, text); err != nil {
		return err
	}
	cp.Asked = false
	if err := e.saveFlow(ctx, owner, flowID, cp); err != nil {
		return err
	}
	if _, err := e.store.Append(ctx, owner, flowID, nil, "answer", map[string]string{"text": text}); err != nil {
		return err
	}
	if err := e.resume(ctx, owner, flowID); err != nil {
		return err
	}
	e.launch(owner, flowID)
	return nil
}

// launch starts the goroutine that drives a flow, unless one is already running.
func (e *Engine) launch(owner, flowID string) {
	e.mu.Lock()
	if _, ok := e.active[flowID]; ok {
		e.mu.Unlock()
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	r := &runner{cancel: cancel, done: make(chan struct{})}
	e.active[flowID] = r
	e.mu.Unlock()
	go func() {
		defer func() {
			// The entry leaves the map before the status is read. A decision made while this run
			// was ending then either finds the entry gone, or leaves a running status that the
			// check below resumes. A stop cancels the context first, so it is never resumed.
			e.mu.Lock()
			delete(e.active, flowID)
			e.mu.Unlock()
			close(r.done)
			if ctx.Err() == nil {
				e.relaunchIfRunning(owner, flowID)
			}
		}()
		e.run(ctx, owner, flowID)
	}()
}

// resume moves a waiting flow to running, once. A flow stopped in the meantime stays stopped.
func (e *Engine) resume(ctx context.Context, owner, flowID string) error {
	err := e.store.MoveFrom(ctx, owner, flowID, flow.Waiting, flow.Running)
	if errors.Is(err, flowstore.ErrStatusChanged) {
		return ErrNotWaiting
	}
	return err
}

// relaunchIfRunning starts the flow again when it is running with no goroutine, which happens
// when a decision landed as the previous run ended.
func (e *Engine) relaunchIfRunning(owner, flowID string) {
	f, err := e.store.Get(context.Background(), owner, flowID)
	if err == nil && f.Status == flow.Running {
		e.launch(owner, flowID)
	}
}

// cancelRun stops the goroutine driving a flow, and waits for it to end.
func (e *Engine) cancelRun(flowID string) {
	e.mu.Lock()
	r := e.active[flowID]
	e.mu.Unlock()
	if r == nil {
		return
	}
	r.cancel()
	select {
	case <-r.done:
	case <-time.After(stopWait):
		slog.Warn("flow run did not stop in time", "flow", flowID)
	}
}

// run drives a flow until it finishes, fails, is stopped or waits for a person. A failure
// that is not a stop is recorded on the flow.
func (e *Engine) run(ctx context.Context, owner, flowID string) {
	sb, err := e.sandboxFor(ctx, owner, flowID)
	if err == nil {
		err = e.execute(ctx, owner, flowID, sb)
	}
	if err != nil && ctx.Err() == nil {
		e.fail(owner, flowID, err)
	}
	f, err := e.store.Get(context.Background(), owner, flowID)
	if err == nil && f.Status.Terminal() {
		e.closeSession(flowID)
	}
}

// execute runs the primary plan, then each planned subtask in order. It returns nil when the
// flow finishes or pauses for a person.
// inWindow reports whether now falls inside the engagement window. The window includes its start
// and excludes its end.
func inWindow(f flowstore.Flow, now time.Time) bool {
	return !now.Before(f.EngagementStartsAt) && now.Before(f.EngagementEndsAt)
}

// windowed refuses every tool call outside the engagement window. A run that is in progress
// when the window closes therefore stops at its next call.
func windowed(f flowstore.Flow, next agent.Gate) agent.Gate {
	return func(ctx context.Context, call llm.ToolCall) (agent.Verdict, string, error) {
		if !inWindow(f, time.Now()) {
			return agent.Deny, "", ErrOutsideWindow
		}
		return next(ctx, call)
	}
}

func (e *Engine) execute(ctx context.Context, owner, flowID string, sb sandbox.Sandbox) error {
	f, err := e.store.Get(ctx, owner, flowID)
	if err != nil {
		return err
	}
	if !inWindow(f, time.Now()) {
		return ErrOutsideWindow
	}
	gate := windowed(f, tools.Gate)
	cp, err := e.loadFlow(ctx, owner, flowID)
	if err != nil {
		return err
	}
	if !cp.PrimaryDone {
		if cp.Primary.Messages == nil {
			cp.Primary = agent.Start(agent.Primary, f.Objective)
		}
		em := e.emitter(owner, flowID, nil)
		st, res, runErr := agent.Continue(ctx, e.llm, e.model("primary"), agent.Primary,
			primaryTools(e.store, owner, flowID), cp.Primary, gate, em.emit)
		cp.Primary = st
		if err := e.saveFlow(ctx, owner, flowID, cp); err != nil {
			return err
		}
		if err := em.failure(); err != nil {
			return err
		}
		if runErr != nil {
			return runErr
		}
		if res.Paused {
			return e.pauseOnQuestion(ctx, owner, flowID, &cp, st.Queue[0])
		}
		cp.PrimaryDone = true
		if err := e.saveFlow(ctx, owner, flowID, cp); err != nil {
			return err
		}
	}
	subs, err := e.store.Subtasks(ctx, owner, flowID)
	if err != nil {
		return err
	}
	for _, sub := range subs {
		if sub.Status == flow.Finished || sub.Status == flow.Failed {
			continue
		}
		// Checked here as well as in the gate: a closed window fails the flow, rather than
		// marking each remaining subtask failed while the flow reports finished.
		if !inWindow(f, time.Now()) {
			return ErrOutsideWindow
		}
		paused, err := e.runSubtask(ctx, sb, owner, flowID, sub, gate)
		if err != nil {
			return err
		}
		if paused {
			return nil
		}
	}
	return e.store.Move(ctx, owner, flowID, flow.Finished)
}

// runSubtask runs one pentester subtask. It reports whether the run paused for a person. A
// subtask that fails on its own is marked failed, and the flow goes on.
func (e *Engine) runSubtask(ctx context.Context, sb sandbox.Sandbox, owner, flowID string, sub flowstore.Subtask, gate agent.Gate) (bool, error) {
	if sub.Status == flow.Created {
		if err := e.store.MoveSubtask(ctx, owner, sub.ID, flow.Running); err != nil {
			return false, err
		}
	}
	sc, err := e.loadSubtask(ctx, owner, sub.ID)
	if err != nil {
		return false, err
	}
	if sc.State.Messages == nil {
		sc.State = agent.Start(agent.Pentester, sub.Goal)
	}
	em := e.emitter(owner, flowID, &sub.ID)
	st, res, runErr := agent.Continue(ctx, e.llm, e.model("pentester"), agent.Pentester,
		pentesterTools(sb), sc.State, gate, em.emit)
	sc.State = st
	if err := e.saveSubtask(ctx, owner, sub.ID, sc); err != nil {
		return false, err
	}
	if err := em.failure(); err != nil {
		return false, err
	}
	if runErr != nil {
		if ctx.Err() != nil {
			return false, runErr
		}
		return false, e.store.MoveSubtask(ctx, owner, sub.ID, flow.Failed)
	}
	if res.Paused {
		return true, e.pauseOnApproval(ctx, owner, flowID, sub, &sc, st.Queue[0])
	}
	if err := e.store.SetSubtaskResult(ctx, owner, sub.ID, capRunes(res.Answer)); err != nil {
		return false, err
	}
	return false, e.store.MoveSubtask(ctx, owner, sub.ID, flow.Finished)
}

// pauseOnQuestion puts the question to the person once, and moves the flow to waiting. A
// question that was already put is not put again when the flow resumes.
func (e *Engine) pauseOnQuestion(ctx context.Context, owner, flowID string, cp *flowCheckpoint, held llm.ToolCall) error {
	if !cp.Asked {
		var a struct {
			Question string `json:"question"`
		}
		if err := json.Unmarshal(held.Args, &a); err != nil {
			return fmt.Errorf("engine: question arguments: %w", err)
		}
		if _, err := e.store.Append(ctx, owner, flowID, nil, "question", map[string]string{"question": a.Question}); err != nil {
			return err
		}
		cp.Asked = true
		if err := e.saveFlow(ctx, owner, flowID, *cp); err != nil {
			return err
		}
	}
	return e.store.Move(ctx, owner, flowID, flow.Waiting)
}

// pauseOnApproval asks for a decision on the held command once, and moves the flow to waiting.
// The tier is the one the risk gate used, so the person sees the same classification.
func (e *Engine) pauseOnApproval(ctx context.Context, owner, flowID string, sub flowstore.Subtask, sc *subtaskCheckpoint, held llm.ToolCall) error {
	if sc.ApprovalID == "" {
		var a struct {
			Command string `json:"command"`
		}
		if err := json.Unmarshal(held.Args, &a); err != nil {
			return fmt.Errorf("engine: held command arguments: %w", err)
		}
		ap, err := e.store.RequestApproval(ctx, owner, flowID, sub.ID, held.Name, a.Command, risk.Classify(a.Command))
		if err != nil {
			return err
		}
		sc.ApprovalID = ap.ID
		if err := e.saveSubtask(ctx, owner, sub.ID, *sc); err != nil {
			return err
		}
	}
	return e.store.Move(ctx, owner, flowID, flow.Waiting)
}

// fail records the cause on the flow and moves a running or waiting flow to failed.
func (e *Engine) fail(owner, flowID string, cause error) {
	ctx := context.Background()
	if _, err := e.store.Append(ctx, owner, flowID, nil, "error", map[string]string{"message": cause.Error()}); err != nil {
		slog.Error("record flow failure", "flow", flowID, "err", err)
	}
	f, err := e.store.Get(ctx, owner, flowID)
	if err != nil || (f.Status != flow.Running && f.Status != flow.Waiting) {
		return
	}
	if err := e.store.Move(ctx, owner, flowID, flow.Failed); err != nil {
		slog.Error("mark flow failed", "flow", flowID, "err", err)
	}
}

// sandboxFor returns the flow's open sandbox, opening it on first use or after a restart.
func (e *Engine) sandboxFor(ctx context.Context, owner, flowID string) (sandbox.Sandbox, error) {
	e.mu.Lock()
	s, ok := e.sessions[flowID]
	e.mu.Unlock()
	if ok {
		return s.sb, nil
	}
	f, err := e.store.Get(ctx, owner, flowID)
	if err != nil {
		return nil, err
	}
	sb, closeFn, err := e.open(ctx, flowID, f.Scope)
	if err != nil {
		return nil, fmt.Errorf("engine: open the flow's sandbox: %w", err)
	}
	e.mu.Lock()
	e.sessions[flowID] = &session{sb: sb, close: closeFn}
	e.mu.Unlock()
	return sb, nil
}

// closeSession closes a flow's sandbox, if it has one. A close that fails is logged, since
// nothing else can act on it: the flow is already over.
func (e *Engine) closeSession(flowID string) {
	e.mu.Lock()
	s := e.sessions[flowID]
	delete(e.sessions, flowID)
	e.mu.Unlock()
	if s == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), stopWait)
	defer cancel()
	if err := s.close(ctx); err != nil {
		slog.Error("close the flow's sandbox", "flow", flowID, "err", err)
	}
}

// emitter writes one run's events to the store. The first write that fails is kept, and the
// run fails with it, so no event is lost without a trace.
type emitter struct {
	store  *flowstore.Store
	owner  string
	flowID string
	sub    *string
	err    error
}

func (e *Engine) emitter(owner, flowID string, sub *string) *emitter {
	return &emitter{store: e.store, owner: owner, flowID: flowID, sub: sub}
}

func (m *emitter) emit(kind string, payload any) {
	if m.err != nil {
		return
	}
	_, m.err = m.store.Append(context.Background(), m.owner, m.flowID, m.sub, kind, payload)
}

func (m *emitter) failure() error {
	return m.err
}

func (e *Engine) loadFlow(ctx context.Context, owner, flowID string) (flowCheckpoint, error) {
	var cp flowCheckpoint
	raw, err := e.store.FlowCheckpoint(ctx, owner, flowID)
	if err != nil {
		return cp, err
	}
	if raw == nil {
		return cp, nil
	}
	if err := json.Unmarshal(raw, &cp); err != nil {
		return cp, fmt.Errorf("engine: flow checkpoint: %w", err)
	}
	return cp, nil
}

func (e *Engine) saveFlow(ctx context.Context, owner, flowID string, cp flowCheckpoint) error {
	raw, err := json.Marshal(cp)
	if err != nil {
		return err
	}
	return e.store.SaveFlowCheckpoint(ctx, owner, flowID, raw)
}

func (e *Engine) loadSubtask(ctx context.Context, owner, subtaskID string) (subtaskCheckpoint, error) {
	var sc subtaskCheckpoint
	raw, err := e.store.SubtaskCheckpoint(ctx, owner, subtaskID)
	if err != nil {
		return sc, err
	}
	if raw == nil {
		return sc, nil
	}
	if err := json.Unmarshal(raw, &sc); err != nil {
		return sc, fmt.Errorf("engine: subtask checkpoint: %w", err)
	}
	return sc, nil
}

func (e *Engine) saveSubtask(ctx context.Context, owner, subtaskID string, sc subtaskCheckpoint) error {
	raw, err := json.Marshal(sc)
	if err != nil {
		return err
	}
	return e.store.SaveSubtaskCheckpoint(ctx, owner, subtaskID, raw)
}

// primaryTools are the tools the Primary Agent may call.
func primaryTools(store *flowstore.Store, owner, flowID string) map[string]agent.Tool {
	return map[string]agent.Tool{
		"subtask_list": tools.Subtasks{Store: store, Owner: owner, FlowID: flowID},
		"ask_user":     tools.AskUser{},
	}
}

// pentesterTools are the tools a pentester run may call. Both work only in the sandbox.
func pentesterTools(sb sandbox.Sandbox) map[string]agent.Tool {
	return map[string]agent.Tool{
		"terminal": tools.Terminal{Sandbox: sb},
		"file":     tools.File{Sandbox: sb},
	}
}

// capRunes cuts s to the most a subtask result may hold.
func capRunes(s string) string {
	if utf8.RuneCountInString(s) <= maxResultRunes {
		return s
	}
	r := []rune(s)
	return string(r[:maxResultRunes])
}
