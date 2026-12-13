package httpapi

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"

	"pentagi/backend/internal/auth"
	"pentagi/backend/internal/engine"
	"pentagi/backend/internal/flow"
	"pentagi/backend/internal/flowstore"
)

// eventPoll is how often an open event stream checks for new events.
const eventPoll = 500 * time.Millisecond

// withFlows answers 503 until AttachFlows has run, so a flow route never claims to run a flow
// it cannot run.
func (s *Server) withFlows(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if s.engine == nil {
			writeError(w, http.StatusServiceUnavailable, "flows are not available on this server")
			return
		}
		next(w, r)
	}
}

type createFlowRequest struct {
	Objective          string    `json:"objective"`
	Scope              []string  `json:"scope"`
	RulesOfEngagement  string    `json:"rules_of_engagement"`
	EngagementStartsAt time.Time `json:"engagement_starts_at"`
	EngagementEndsAt   time.Time `json:"engagement_ends_at"`
	Acknowledged       bool      `json:"acknowledged"`
}

// createFlow stores a flow in the created status. The person must acknowledge the rules of
// engagement; the store records who acknowledged them, and when.
func (s *Server) createFlow(w http.ResponseWriter, r *http.Request) {
	var req createFlowRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	if !req.Acknowledged {
		writeError(w, http.StatusBadRequest, "acknowledge the rules of engagement to create a flow")
		return
	}
	f, err := s.flows.Create(r.Context(), userFrom(r.Context()).ID, flowstore.NewFlow{
		Objective:          req.Objective,
		Scope:              req.Scope,
		RulesOfEngagement:  req.RulesOfEngagement,
		EngagementStartsAt: req.EngagementStartsAt,
		EngagementEndsAt:   req.EngagementEndsAt,
	}, time.Now())
	if err != nil {
		flowError(w, r, err)
		return
	}
	if !s.audited(w, r, "flow.create") {
		return
	}
	writeJSON(w, http.StatusCreated, f)
}

func (s *Server) listFlows(w http.ResponseWriter, r *http.Request) {
	flows, err := s.flows.List(r.Context(), userFrom(r.Context()).ID)
	if err != nil {
		flowError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, flows)
}

func (s *Server) getFlow(w http.ResponseWriter, r *http.Request) {
	f, err := s.flows.Get(r.Context(), userFrom(r.Context()).ID, r.PathValue("id"))
	if err != nil {
		flowError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, f)
}

// startFlow begins the run. It answers 202: the run continues in the background, and the event
// stream shows its progress.
func (s *Server) startFlow(w http.ResponseWriter, r *http.Request) {
	if err := s.engine.Start(r.Context(), userFrom(r.Context()).ID, r.PathValue("id")); err != nil {
		flowError(w, r, err)
		return
	}
	if !s.audited(w, r, "flow.start") {
		return
	}
	w.WriteHeader(http.StatusAccepted)
}

func (s *Server) stopFlow(w http.ResponseWriter, r *http.Request) {
	if err := s.engine.Stop(r.Context(), userFrom(r.Context()).ID, r.PathValue("id")); err != nil {
		flowError(w, r, err)
		return
	}
	if !s.audited(w, r, "flow.stop") {
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

type answerRequest struct {
	Text string `json:"text"`
}

// answerFlow gives the person's answer to the question a waiting flow asked.
func (s *Server) answerFlow(w http.ResponseWriter, r *http.Request) {
	var req answerRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	if strings.TrimSpace(req.Text) == "" {
		writeError(w, http.StatusBadRequest, "the answer must not be empty")
		return
	}
	if err := s.engine.Answer(r.Context(), userFrom(r.Context()).ID, r.PathValue("id"), req.Text); err != nil {
		flowError(w, r, err)
		return
	}
	if !s.audited(w, r, "flow.answer") {
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) listSubtasks(w http.ResponseWriter, r *http.Request) {
	owner, id := userFrom(r.Context()).ID, r.PathValue("id")
	if _, err := s.flows.Get(r.Context(), owner, id); err != nil {
		flowError(w, r, err)
		return
	}
	subtasks, err := s.flows.Subtasks(r.Context(), owner, id)
	if err != nil {
		flowError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, subtasks)
}

type decisionRequest struct {
	Decision string `json:"decision"`
}

// decideApproval approves or denies the command a pentester is holding for a person.
func (s *Server) decideApproval(w http.ResponseWriter, r *http.Request) {
	var req decisionRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	if req.Decision != "approve" && req.Decision != "deny" {
		writeError(w, http.StatusBadRequest, `decision must be "approve" or "deny"`)
		return
	}
	if err := s.engine.Decide(r.Context(), userFrom(r.Context()).ID, r.PathValue("id"), req.Decision == "approve"); err != nil {
		flowError(w, r, err)
		return
	}
	if !s.audited(w, r, "approval."+req.Decision) {
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// streamEvents sends the flow's events as Server-Sent Events, from the cursor the client sent.
// It ends once a finished or failed flow has nothing left to send.
func (s *Server) streamEvents(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	owner, id := userFrom(ctx).ID, r.PathValue("id")
	if _, err := s.flows.Get(ctx, owner, id); err != nil {
		flowError(w, r, err)
		return
	}
	after, ok := lastEventID(r)
	if !ok {
		writeError(w, http.StatusBadRequest, "the event cursor must be a whole number of zero or more")
		return
	}
	// The server's write timeout would cut a long stream, so the stream clears it for itself. A
	// writer that keeps no deadlines answers ErrNotSupported, and then there is nothing to clear.
	rc := http.NewResponseController(w)
	if err := rc.SetWriteDeadline(time.Time{}); err != nil && !errors.Is(err, http.ErrNotSupported) {
		serverError(w, r, err)
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.WriteHeader(http.StatusOK)

	ticker := time.NewTicker(eventPoll)
	defer ticker.Stop()
	for {
		status, events, err := s.nextEvents(ctx, owner, id, after)
		if err != nil {
			if ctx.Err() == nil {
				slog.ErrorContext(ctx, "event stream failed", "flow", id, "err", err)
			}
			return
		}
		for _, ev := range events {
			if _, err := fmt.Fprintf(w, "id: %d\nevent: %s\ndata: %s\n\n", ev.ID, ev.Kind, ev.Payload); err != nil {
				return
			}
			after = ev.ID
		}
		if err := rc.Flush(); err != nil {
			return
		}
		if status.Terminal() && len(events) == 0 {
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

// nextEvents reads the flow's status, then its events after the cursor. The status is read first,
// so when it is terminal, the events read after it are complete.
func (s *Server) nextEvents(ctx context.Context, owner, id string, after int64) (flow.Status, []flowstore.Event, error) {
	f, err := s.flows.Get(ctx, owner, id)
	if err != nil {
		return "", nil, err
	}
	events, err := s.flows.Events(ctx, owner, id, after)
	return f.Status, events, err
}

// lastEventID returns the cursor a client resumes from: the Last-Event-ID header that a browser
// sends on reconnect, or the after query parameter. A new stream starts at zero. It reports false
// for a cursor that is not a whole number of zero or more.
func lastEventID(r *http.Request) (int64, bool) {
	raw := r.Header.Get("Last-Event-ID")
	if raw == "" {
		raw = r.URL.Query().Get("after")
	}
	if raw == "" {
		return 0, true
	}
	n, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || n < 0 {
		return 0, false
	}
	return n, true
}

// audited records a successful action on the caller's account. It reports false after writing a
// server error, so the caller stops: an action that cannot be logged is not answered as done.
func (s *Server) audited(w http.ResponseWriter, r *http.Request, action string) bool {
	if err := auth.Audit(r.Context(), s.pool, userFrom(r.Context()).Username, action, "success", clientIP(r)); err != nil {
		serverError(w, r, err)
		return false
	}
	return true
}

// flowError answers a failed flow action. A flow that is missing or belongs to someone else is
// a 404, input the store refuses is a 400, and a request the flow's status does not allow is a
// 409. Anything else is logged and hidden.
func flowError(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, flowstore.ErrNotFound):
		writeError(w, http.StatusNotFound, "not found")
	case errors.Is(err, flowstore.ErrInvalid):
		writeError(w, http.StatusBadRequest, err.Error())
	case errors.Is(err, engine.ErrNotStartable), errors.Is(err, engine.ErrNotStoppable),
		errors.Is(err, engine.ErrNotWaiting), errors.Is(err, engine.ErrNoQuestion),
		errors.Is(err, engine.ErrOutsideWindow),
		errors.Is(err, flowstore.ErrNotPending), errors.Is(err, flowstore.ErrStatusChanged),
		errors.Is(err, flow.ErrBadTransition):
		writeError(w, http.StatusConflict, err.Error())
	default:
		serverError(w, r, err)
	}
}
