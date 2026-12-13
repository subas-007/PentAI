// Package flow holds the status rules for flows and subtasks (spec §8). It does no I/O, so
// the rules can be checked on their own, and the engine and the store both call it.
package flow

import (
	"errors"
	"fmt"
	"slices"
)

// Status is the state of a flow or of one subtask.
type Status string

const (
	Created  Status = "created"
	Running  Status = "running"
	Waiting  Status = "waiting" // for the user: an answer or an approval
	Finished Status = "finished"
	Failed   Status = "failed"
	Stopped  Status = "stopped" // the user's pause; a stopped flow resumes
)

// All lists every status, in spec order.
var All = []Status{Created, Running, Waiting, Finished, Failed, Stopped}

var (
	// ErrBadTransition means a status may not move to the requested one.
	ErrBadTransition = errors.New("flow: status cannot move that way")
	// ErrUnknownStatus means the text names no status.
	ErrUnknownStatus = errors.New("flow: unknown status")
)

// moves is the transition table. A status with no entry has no moves out.
var moves = map[Status][]Status{
	Created: {Running, Stopped},
	Running: {Waiting, Finished, Failed, Stopped},
	Waiting: {Running, Stopped, Failed},
	Stopped: {Running},
}

// Check returns nil if a flow or subtask may move from one status to another, and an error
// wrapping ErrBadTransition otherwise.
func Check(from, to Status) error {
	if slices.Contains(moves[from], to) {
		return nil
	}
	return fmt.Errorf("%w: %s to %s", ErrBadTransition, from, to)
}

// Parse returns the status the text names, or an error wrapping ErrUnknownStatus.
func Parse(s string) (Status, error) {
	st := Status(s)
	if !slices.Contains(All, st) {
		return "", fmt.Errorf("%w: %q", ErrUnknownStatus, s)
	}
	return st, nil
}

// Terminal reports whether the status has no moves out: a finished or failed flow is over.
func (s Status) Terminal() bool {
	return len(moves[s]) == 0
}
