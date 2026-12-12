package sandbox

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"
)

// TestLiveFileToolKeepsFilesAcrossCommandsAndCapsThem drives the file tool on a real engine.
// A file one command writes is read by a later command, which runs in a new container, so
// the work volume outlives each command. The volume also refuses to grow past its cap.
func TestLiveFileToolKeepsFilesAcrossCommandsAndCapsThem(t *testing.T) {
	host, certs, image, gateway := liveEngine(t)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()

	cli, err := NewEngineClient(host, certs)
	if err != nil {
		t.Fatal(err)
	}
	d := liveFlow(ctx, t, cli, image, gateway, "live-files")

	if _, err := d.File(ctx, FileRequest{Op: FileWrite, Path: "notes/a.txt", Content: []byte("hello\n")}); err != nil {
		t.Fatalf("write = %v", err)
	}
	res, err := d.Exec(ctx, ExecRequest{Command: "cat notes/a.txt"})
	if err != nil || res.ExitCode != 0 || res.Stdout != "hello\n" {
		t.Fatalf("a later command does not see the written file: %+v, %v", res, err)
	}
	read, err := d.File(ctx, FileRequest{Op: FileRead, Path: "notes/a.txt"})
	if err != nil || string(read.Content) != "hello\n" {
		t.Fatalf("read = %q, %v; want hello", read.Content, err)
	}
	listed, err := d.File(ctx, FileRequest{Op: FileList})
	if err != nil || !slices.Equal(listed.Entries, []string{"notes"}) {
		t.Fatalf("list = %v, %v; want [notes]", listed.Entries, err)
	}

	res, err = d.Exec(ctx, ExecRequest{Command: "pwd", Cwd: "notes"})
	if err != nil || res.Stdout != "/work/notes\n" {
		t.Fatalf("working directory = %+v, %v; want /work/notes", res, err)
	}

	if _, err := d.File(ctx, FileRequest{Op: FileRead, Path: "missing.txt"}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("read of a missing file = %v, want ErrNotFound", err)
	}
	if _, err := d.File(ctx, FileRequest{Op: FileDelete, Path: "notes/a.txt"}); err != nil {
		t.Fatalf("delete = %v", err)
	}
	if _, err := d.File(ctx, FileRequest{Op: FileRead, Path: "notes/a.txt"}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("read after delete = %v, want ErrNotFound", err)
	}

	// The volume is capped at 64 MiB. Writing 70 MiB must fail, and the write must not succeed
	// by growing the volume past the cap.
	res, err = d.Exec(ctx, ExecRequest{Command: "dd if=/dev/zero of=big bs=1M count=70 2>/dev/null; echo $?"})
	if err != nil || strings.TrimSpace(res.Stdout) == "0" {
		t.Fatalf("a 70 MiB write into a 64 MiB volume succeeded: %+v, %v", res, err)
	}

	if err := d.Close(ctx); err != nil {
		t.Fatalf("Close = %v", err)
	}
}
