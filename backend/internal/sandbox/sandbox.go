// Package sandbox is the tool-execution contract (spec §7). Real implementations
// run commands in ephemeral Docker containers. Phase 0 ships only a replay fake,
// so the rest of the stack can be tested without any container.
package sandbox

import (
	"context"
	"errors"
	"fmt"
	"path"
	"strings"
	"time"
)

const (
	MaxTimeout = 10800 * time.Second // hard cap from spec §7
)

var (
	ErrEmptyCommand   = errors.New("sandbox: empty command")
	ErrBadTimeout     = errors.New("sandbox: timeout must not be negative")
	ErrTimeoutTooLong = errors.New("sandbox: timeout exceeds the cap")
	ErrBadPath        = errors.New("sandbox: path is empty, absolute, has a backslash, or escapes the sandbox root")
	ErrNotFound       = errors.New("sandbox: not found")
)

type ExecRequest struct {
	Command string
	Timeout time.Duration // shortcut: replay never enforces timeouts; zero means 1200s in the real sandbox, Phase 3
}

type ExecResult struct {
	Stdout   string
	Stderr   string
	ExitCode int
}

type FileOp string

const (
	FileRead   FileOp = "read"
	FileWrite  FileOp = "write"
	FileList   FileOp = "list"
	FileDelete FileOp = "delete"
)

type FileRequest struct {
	Op      FileOp
	Path    string
	Content []byte // write only
}

type FileResult struct {
	Content []byte   // read only
	Entries []string // list only
}

type Sandbox interface {
	Exec(ctx context.Context, req ExecRequest) (ExecResult, error)
	File(ctx context.Context, req FileRequest) (FileResult, error)
}

// Validate checks an exec request against the terminal tool contract.
func (r ExecRequest) Validate() error {
	switch {
	case strings.TrimSpace(r.Command) == "":
		return ErrEmptyCommand
	case r.Timeout < 0:
		return ErrBadTimeout
	case r.Timeout > MaxTimeout:
		return ErrTimeoutTooLong
	}
	return nil
}

// CleanPath returns a canonical relative path inside the sandbox root, or
// refuses it. Absolute paths and paths that climb above the root are rejected.
func CleanPath(p string) (string, error) {
	if p == "" || path.IsAbs(p) || strings.ContainsRune(p, '\\') {
		return "", fmt.Errorf("%w: %q", ErrBadPath, p)
	}
	c := path.Clean(p)
	if c == ".." || strings.HasPrefix(c, "../") {
		return "", fmt.Errorf("%w: %q", ErrBadPath, p)
	}
	return c, nil
}
