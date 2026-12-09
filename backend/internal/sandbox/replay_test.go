package sandbox

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestExecReturnsRecordedResult(t *testing.T) {
	sb := NewReplay(map[string]ExecResult{"id": {Stdout: "uid=0", ExitCode: 0}})
	res, err := sb.Exec(context.Background(), ExecRequest{Command: "id"})
	if err != nil || res.Stdout != "uid=0" {
		t.Fatalf("res = %+v, err = %v", res, err)
	}
}

func TestExecRefusesUnrecordedCommand(t *testing.T) {
	sb := NewReplay(nil)
	_, err := sb.Exec(context.Background(), ExecRequest{Command: "nmap 10.0.0.5"})
	if !errors.Is(err, ErrNoFixture) {
		t.Fatalf("err = %v, want ErrNoFixture", err)
	}
}

func TestExecRejectsBadRequests(t *testing.T) {
	sb := NewReplay(map[string]ExecResult{"id": {}})
	cases := map[string]struct {
		req  ExecRequest
		want error
	}{
		"empty command": {ExecRequest{Command: "   "}, ErrEmptyCommand},
		"negative":      {ExecRequest{Command: "id", Timeout: -time.Second}, ErrBadTimeout},
		"over the cap":  {ExecRequest{Command: "id", Timeout: MaxTimeout + time.Second}, ErrTimeoutTooLong},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := sb.Exec(context.Background(), tc.req); !errors.Is(err, tc.want) {
				t.Fatalf("err = %v, want %v", err, tc.want)
			}
		})
	}
}

func TestFileRoundTrip(t *testing.T) {
	ctx := context.Background()
	sb := NewReplay(nil)
	if _, err := sb.File(ctx, FileRequest{Op: FileWrite, Path: "out/scan.txt", Content: []byte("22/tcp")}); err != nil {
		t.Fatal(err)
	}
	read, err := sb.File(ctx, FileRequest{Op: FileRead, Path: "out/scan.txt"})
	if err != nil || string(read.Content) != "22/tcp" {
		t.Fatalf("read = %q, err = %v", read.Content, err)
	}
	list, err := sb.File(ctx, FileRequest{Op: FileList, Path: "out"})
	if err != nil || len(list.Entries) != 1 || list.Entries[0] != "out/scan.txt" {
		t.Fatalf("list = %+v, err = %v", list.Entries, err)
	}
	if _, err := sb.File(ctx, FileRequest{Op: FileDelete, Path: "out/scan.txt"}); err != nil {
		t.Fatal(err)
	}
	if _, err := sb.File(ctx, FileRequest{Op: FileRead, Path: "out/scan.txt"}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("read after delete err = %v, want ErrNotFound", err)
	}
}

func TestRootIsListableButNotAFile(t *testing.T) {
	ctx := context.Background()
	sb := NewReplay(nil)
	if _, err := sb.File(ctx, FileRequest{Op: FileWrite, Path: "."}); !errors.Is(err, ErrBadPath) {
		t.Fatalf("write to root err = %v, want ErrBadPath", err)
	}
	if _, err := sb.File(ctx, FileRequest{Op: FileList, Path: "."}); err != nil {
		t.Fatalf("list root err = %v", err)
	}
}

func TestZeroValueReplayAcceptsWrites(t *testing.T) {
	var zero Replay
	if _, err := zero.File(context.Background(), FileRequest{Op: FileWrite, Path: "a", Content: []byte("x")}); err != nil {
		t.Fatal(err)
	}
}

func TestFileRefusesPathsOutsideRoot(t *testing.T) {
	sb := NewReplay(nil)
	for _, p := range []string{"", "/etc/passwd", "../secret", "a/../../b", "..\\victim.txt", "a\\..\\..\\b", "a/.."} {
		_, err := sb.File(context.Background(), FileRequest{Op: FileWrite, Path: p, Content: []byte("x")})
		if !errors.Is(err, ErrBadPath) {
			t.Errorf("path %q: err = %v, want ErrBadPath", p, err)
		}
	}
}
