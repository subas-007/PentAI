package sandbox

import (
	"context"
	"errors"
	"strings"
	"testing"
)

// fileCommand must quote every path, so a name cannot break out of its argument.
func TestFileCommandQuotesEveryPath(t *testing.T) {
	cmd, err := fileCommand(FileRequest{Op: FileRead, Path: "x'; rm -rf / #"})
	if err != nil {
		t.Fatal(err)
	}
	if want := `cat -- 'x'\''; rm -rf / #'`; cmd != want {
		t.Fatalf("command = %q, want %q", cmd, want)
	}
}

func TestFileCommandListsTheWorkRootByDefault(t *testing.T) {
	cmd, err := fileCommand(FileRequest{Op: FileList})
	if err != nil {
		t.Fatal(err)
	}
	if cmd != "ls -1A -- '.'" {
		t.Fatalf("command = %q, want the work root", cmd)
	}
}

func TestFileWriteSendsTheContentEncodedAndCreatesItsDirectory(t *testing.T) {
	cmd, err := fileCommand(FileRequest{Op: FileWrite, Path: "notes/a.txt", Content: []byte("hello")})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"mkdir -p -- 'notes'", "printf %s 'aGVsbG8='", "base64 -d > 'notes/a.txt'"} {
		if !strings.Contains(cmd, want) {
			t.Errorf("command %q lacks %q", cmd, want)
		}
	}
}

func TestFileOperationsRefuseWhatTheyMustNot(t *testing.T) {
	big := make([]byte, maxFileWriteBytes+1)
	for name, req := range map[string]FileRequest{
		"read outside the volume":   {Op: FileRead, Path: "../etc/passwd"},
		"read an absolute path":     {Op: FileRead, Path: "/etc/passwd"},
		"delete the work root":      {Op: FileDelete, Path: "."},
		"write over the work root":  {Op: FileWrite, Path: ".", Content: []byte("x")},
		"write past the size limit": {Op: FileWrite, Path: "big", Content: big},
	} {
		if _, err := fileCommand(req); err == nil {
			t.Errorf("%s: fileCommand accepted it", name)
		}
	}
	if _, err := fileCommand(FileRequest{Op: "rename", Path: "a"}); !errors.Is(err, ErrFileOp) {
		t.Errorf("unknown operation = %v, want ErrFileOp", err)
	}
}

func TestFileFailureMapsAMissingFileToErrNotFound(t *testing.T) {
	err := fileFailure(FileRead, ExecResult{ExitCode: 1, Stderr: "cat: can't open 'a': No such file or directory\n"})
	if !errors.Is(err, ErrNotFound) {
		t.Fatalf("fileFailure = %v, want ErrNotFound", err)
	}
}

// File reads through the same tool path as any command. The fake engine answers "hello"
// on stdout, so a successful read returns exactly that.
func TestFileReadReturnsTheCommandsOutput(t *testing.T) {
	eng := newFakeEngine()
	eng.update(func(f *fakeEngine) { f.waitStatus = 0 })
	d := openForTest(t, eng)
	res, err := d.File(context.Background(), FileRequest{Op: FileRead, Path: "a.txt"})
	if err != nil {
		t.Fatalf("File = %v", err)
	}
	if string(res.Content) != "hello\n" {
		t.Fatalf("content = %q, want the command's stdout", res.Content)
	}
}

func TestFileListSplitsTheOutputIntoEntries(t *testing.T) {
	eng := newFakeEngine()
	eng.update(func(f *fakeEngine) { f.waitStatus = 0 })
	d := openForTest(t, eng)
	res, err := d.File(context.Background(), FileRequest{Op: FileList})
	if err != nil {
		t.Fatalf("File = %v", err)
	}
	if len(res.Entries) != 1 || res.Entries[0] != "hello" {
		t.Fatalf("entries = %q, want [hello]", res.Entries)
	}
}

func TestFileOperationsReportAFailedCommand(t *testing.T) {
	eng := newFakeEngine()
	eng.update(func(f *fakeEngine) { f.waitStatus = 2 })
	d := openForTest(t, eng)
	if _, err := d.File(context.Background(), FileRequest{Op: FileDelete, Path: "a.txt"}); err == nil {
		t.Fatal("File = nil, want the failed command reported")
	}
}
