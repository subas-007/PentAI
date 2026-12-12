package sandbox

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"path"
	"slices"
	"sync"
)

// ErrNoFixture is returned when no result was recorded for a command.
var ErrNoFixture = errors.New("sandbox: no recorded result for command")

// Replay serves recorded command results and keeps files in memory. It never
// runs anything: an unrecorded command is an error, so a test cannot touch a
// real tool by accident.
type Replay struct {
	fixtures map[string]ExecResult // read-only after construction

	mu    sync.Mutex
	files map[string][]byte
}

var _ Sandbox = (*Replay)(nil)

func NewReplay(fixtures map[string]ExecResult) *Replay {
	return &Replay{
		fixtures: maps.Clone(fixtures),
		files:    map[string][]byte{},
	}
}

func (r *Replay) Exec(ctx context.Context, req ExecRequest) (ExecResult, error) {
	if err := ctx.Err(); err != nil {
		return ExecResult{}, err
	}
	if err := req.Validate(); err != nil {
		return ExecResult{}, err
	}
	fixture, ok := r.fixtures[req.Command]
	if !ok {
		return ExecResult{}, fmt.Errorf("%w: %q", ErrNoFixture, req.Command)
	}
	// Replay streams stdout, then stderr. A real run interleaves them.
	sink := newOutputSink(req.OnOutput)
	sink.write(StreamStdout, fixture.Stdout)
	sink.write(StreamStderr, fixture.Stderr)
	res := sink.result(fixture.ExitCode)
	res.Truncated = res.Truncated || fixture.Truncated // a recorded cut replays as recorded
	return res, nil
}

func (r *Replay) File(ctx context.Context, req FileRequest) (FileResult, error) {
	if err := ctx.Err(); err != nil {
		return FileResult{}, err
	}
	p, err := CleanPath(req.Path)
	if err != nil {
		return FileResult{}, err
	}

	if p == "." && req.Op != FileList {
		return FileResult{}, fmt.Errorf("%w: the root is not a file", ErrBadPath)
	}

	r.mu.Lock()
	defer r.mu.Unlock()
	switch req.Op {
	case FileWrite:
		if r.files == nil {
			r.files = map[string][]byte{}
		}
		r.files[p] = slices.Clone(req.Content)
		return FileResult{}, nil
	case FileRead:
		data, ok := r.files[p]
		if !ok {
			return FileResult{}, fmt.Errorf("%w: %s", ErrNotFound, p)
		}
		return FileResult{Content: slices.Clone(data)}, nil
	case FileDelete:
		if _, ok := r.files[p]; !ok {
			return FileResult{}, fmt.Errorf("%w: %s", ErrNotFound, p)
		}
		delete(r.files, p)
		return FileResult{}, nil
	case FileList:
		var entries []string
		for name := range r.files {
			if path.Dir(name) == p {
				entries = append(entries, name)
			}
		}
		slices.Sort(entries)
		return FileResult{Entries: entries}, nil
	default:
		return FileResult{}, fmt.Errorf("sandbox: unknown file op %q", req.Op)
	}
}
