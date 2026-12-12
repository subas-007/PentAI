package sandbox

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"path"
	"strings"
	"time"

	"github.com/moby/moby/client"
)

// This file holds the flow's work volume and the file tool that works in it. The volume is
// a tmpfs owned by the tool user and capped in size. A flow's files persist across its
// commands, because the gateway holds the volume and every command inherits it. They cannot
// outgrow the cap or fill the host's disk.

const (
	// workRoot is where the work volume is mounted in the gateway and in every command.
	workRoot = "/work"
	// workVolumeBytes caps a flow's files. A tmpfs cannot grow past it.
	workVolumeBytes = 64 << 20
	// maxFileWriteBytes caps one write, which travels inside the command.
	maxFileWriteBytes = 64 << 10
	// fileTimeout bounds one file operation.
	fileTimeout = 60 * time.Second
)

var (
	// ErrVolumeMismatch means the work volume carries another flow's label. The driver leaves
	// it alone and refuses the flow.
	ErrVolumeMismatch = errors.New("sandbox: work volume is not the one this driver created")
	// ErrFileTooLarge means a file is larger than the tool's limit.
	ErrFileTooLarge = errors.New("sandbox: file is larger than the tool's limit")
	// ErrFileOp means the file request names an operation the tool does not have.
	ErrFileOp = errors.New("sandbox: unknown file operation")
)

// createWorkVolume creates the flow's work volume. An existing volume with the same name is
// used only if it carries this flow's label. Any other volume is someone else's, and it is
// left alone.
func (d *DockerSandbox) createWorkVolume(ctx context.Context) error {
	created, err := d.cli.VolumeCreate(ctx, client.VolumeCreateOptions{
		Name:   d.volumeName,
		Driver: "local",
		DriverOpts: map[string]string{
			"type":   "tmpfs",
			"device": "tmpfs",
			// The tool user owns the volume, so a command writes to it without privilege.
			"o": fmt.Sprintf("size=%d,uid=65534,gid=65534,mode=0700", workVolumeBytes),
		},
		Labels: map[string]string{flowLabel: d.flowID},
	})
	if err != nil {
		return fmt.Errorf("sandbox: create work volume: %w", err)
	}
	if created.Volume.Labels[flowLabel] != d.flowID {
		return ErrVolumeMismatch
	}
	d.volumeOwned = true
	return nil
}

// workDir returns the directory a command starts in: the root of the work volume, or a
// directory under it. The caller has validated cwd.
func workDir(cwd string) string {
	if cwd == "" {
		return workRoot
	}
	return path.Join(workRoot, cwd)
}

// File runs one file operation on the flow's work volume. The operation is a command in its
// own tool container, so it has the same isolation and limits as any command.
func (d *DockerSandbox) File(ctx context.Context, req FileRequest) (FileResult, error) {
	command, err := fileCommand(req)
	if err != nil {
		return FileResult{}, err
	}
	res, err := d.Exec(ctx, ExecRequest{Command: command, Timeout: fileTimeout})
	if err != nil {
		return FileResult{}, err
	}
	if res.ExitCode != 0 {
		return FileResult{}, fileFailure(req.Op, res)
	}
	switch req.Op {
	case FileRead:
		if res.Truncated {
			return FileResult{}, ErrFileTooLarge
		}
		return FileResult{Content: []byte(res.Stdout)}, nil
	case FileList:
		if res.Truncated {
			return FileResult{}, ErrFileTooLarge
		}
		var entries []string
		if out := strings.TrimRight(res.Stdout, "\n"); out != "" {
			entries = strings.Split(out, "\n")
		}
		return FileResult{Entries: entries}, nil
	}
	return FileResult{}, nil
}

// fileCommand returns the shell command for one file operation. Every path is quoted and
// checked by CleanPath, and a write sends its content base64-encoded, so no byte of the
// request can change the command. The work root itself is never written or deleted.
func fileCommand(req FileRequest) (string, error) {
	switch req.Op {
	case FileList:
		dir := req.Path
		if dir == "" {
			dir = "."
		}
		c, err := CleanPath(dir)
		if err != nil {
			return "", err
		}
		return "ls -1A -- " + shellQuote(c), nil
	case FileRead:
		c, err := CleanPath(req.Path)
		if err != nil {
			return "", err
		}
		return "cat -- " + shellQuote(c), nil
	case FileDelete:
		c, err := cleanNonRoot(req.Path)
		if err != nil {
			return "", err
		}
		return "rm -f -- " + shellQuote(c), nil
	case FileWrite:
		if len(req.Content) > maxFileWriteBytes {
			return "", ErrFileTooLarge
		}
		c, err := cleanNonRoot(req.Path)
		if err != nil {
			return "", err
		}
		encoded := base64.StdEncoding.EncodeToString(req.Content)
		return "mkdir -p -- " + shellQuote(path.Dir(c)) +
			" && printf %s " + shellQuote(encoded) + " | base64 -d > " + shellQuote(c), nil
	}
	return "", ErrFileOp
}

// cleanNonRoot is CleanPath for a path that names an entry, never the work root itself.
func cleanNonRoot(p string) (string, error) {
	c, err := CleanPath(p)
	if err != nil {
		return "", err
	}
	if c == "." {
		return "", fmt.Errorf("%w: %q", ErrBadPath, p)
	}
	return c, nil
}

// fileFailure names why a file command failed. A missing file is ErrNotFound, so callers
// can tell it apart from a failure of the tool itself.
func fileFailure(op FileOp, res ExecResult) error {
	if strings.Contains(res.Stderr, "No such file") {
		return ErrNotFound
	}
	return fmt.Errorf("sandbox: file %s failed with exit %d", op, res.ExitCode)
}

// shellQuote wraps s in single quotes, so the shell reads it as one word.
func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}
