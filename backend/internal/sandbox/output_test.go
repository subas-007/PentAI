package sandbox

import (
	"context"
	"strings"
	"sync"
	"testing"
	"unicode/utf8"
)

type chunk struct {
	stream Stream
	data   string
}

// recordChunks returns an OnOutput callback that appends every chunk to out.
func recordChunks(out *[]chunk) func(Stream, string) {
	return func(s Stream, d string) { *out = append(*out, chunk{s, d}) }
}

func streamedBytes(chunks []chunk) int {
	n := 0
	for _, c := range chunks {
		n += len(c.data)
	}
	return n
}

func TestExecStreamsStdoutThenStderrThroughOnOutput(t *testing.T) {
	sb := NewReplay(map[string]ExecResult{"cmd": {Stdout: "out", Stderr: "err", ExitCode: 2}})
	var got []chunk
	res, err := sb.Exec(context.Background(), ExecRequest{Command: "cmd", OnOutput: recordChunks(&got)})
	if err != nil {
		t.Fatal(err)
	}
	want := []chunk{{StreamStdout, "out"}, {StreamStderr, "err"}}
	if len(got) != len(want) || got[0] != want[0] || got[1] != want[1] {
		t.Fatalf("streamed %v, want %v", got, want)
	}
	if res.Stdout != "out" || res.Stderr != "err" || res.ExitCode != 2 || res.Truncated {
		t.Fatalf("result = %+v, want the fixture unchanged and not truncated", res)
	}
}

func TestExecCapsOutputAndMarksTruncation(t *testing.T) {
	sb := NewReplay(map[string]ExecResult{"cmd": {Stdout: strings.Repeat("a", MaxOutputBytes+10)}})
	var got []chunk
	res, err := sb.Exec(context.Background(), ExecRequest{Command: "cmd", OnOutput: recordChunks(&got)})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Stdout) != MaxOutputBytes || !res.Truncated {
		t.Fatalf("len(Stdout) = %d, Truncated = %v; want %d and true", len(res.Stdout), res.Truncated, MaxOutputBytes)
	}
	if n := streamedBytes(got); n != MaxOutputBytes {
		t.Fatalf("streamed %d bytes past the cap, want %d", n, MaxOutputBytes)
	}
}

func TestExecCapsStderrAgainstTheSameBudget(t *testing.T) {
	sb := NewReplay(map[string]ExecResult{"cmd": {
		Stdout: strings.Repeat("a", MaxOutputBytes-3),
		Stderr: "0123456789",
	}})
	var got []chunk
	res, err := sb.Exec(context.Background(), ExecRequest{Command: "cmd", OnOutput: recordChunks(&got)})
	if err != nil {
		t.Fatal(err)
	}
	if res.Stderr != "012" || !res.Truncated {
		t.Fatalf("Stderr = %q, Truncated = %v; want 012 and true", res.Stderr, res.Truncated)
	}
	if last := got[len(got)-1]; last != (chunk{StreamStderr, "012"}) {
		t.Fatalf("last streamed chunk = %+v, want the 012 that was kept", last)
	}
}

func TestCapBoundaries(t *testing.T) {
	cases := []struct {
		name                   string
		stdout, stderr         string
		wantStdout, wantStderr string
		wantTruncated          bool
	}{
		{
			name:       "exactly at the cap is not truncated",
			stdout:     strings.Repeat("a", MaxOutputBytes),
			wantStdout: strings.Repeat("a", MaxOutputBytes),
		},
		{
			name:          "one byte over the cap is cut",
			stdout:        strings.Repeat("a", MaxOutputBytes+1),
			wantStdout:    strings.Repeat("a", MaxOutputBytes),
			wantTruncated: true,
		},
		{
			name:          "stderr after a full stdout is dropped",
			stdout:        strings.Repeat("a", MaxOutputBytes),
			stderr:        "x",
			wantStdout:    strings.Repeat("a", MaxOutputBytes),
			wantTruncated: true,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			sb := NewReplay(map[string]ExecResult{"cmd": {Stdout: tc.stdout, Stderr: tc.stderr}})
			var got []chunk
			res, err := sb.Exec(context.Background(), ExecRequest{Command: "cmd", OnOutput: recordChunks(&got)})
			if err != nil {
				t.Fatal(err)
			}
			if res.Stdout != tc.wantStdout || res.Stderr != tc.wantStderr || res.Truncated != tc.wantTruncated {
				t.Fatalf("stdout %d bytes, stderr %d bytes, truncated %v; want %d, %d, %v",
					len(res.Stdout), len(res.Stderr), res.Truncated,
					len(tc.wantStdout), len(tc.wantStderr), tc.wantTruncated)
			}
			if n := streamedBytes(got); n != len(tc.wantStdout)+len(tc.wantStderr) {
				t.Fatalf("streamed %d bytes, want %d", n, len(tc.wantStdout)+len(tc.wantStderr))
			}
		})
	}
}

func TestCutNeverSplitsACharacter(t *testing.T) {
	// The euro sign is three bytes and starts one byte before the cap, so a plain
	// byte cut would leave half of it behind.
	sb := NewReplay(map[string]ExecResult{"cmd": {Stdout: strings.Repeat("a", MaxOutputBytes-1) + "€"}})
	res, err := sb.Exec(context.Background(), ExecRequest{Command: "cmd"})
	if err != nil {
		t.Fatal(err)
	}
	if !utf8.ValidString(res.Stdout) || len(res.Stdout) != MaxOutputBytes-1 || !res.Truncated {
		t.Fatalf("len = %d, valid UTF-8 = %v, truncated = %v; want %d, true, true",
			len(res.Stdout), utf8.ValidString(res.Stdout), res.Truncated, MaxOutputBytes-1)
	}
}

func TestReplayReportsRecordedTruncation(t *testing.T) {
	sb := NewReplay(map[string]ExecResult{"cmd": {Stdout: "short", Truncated: true}})
	res, err := sb.Exec(context.Background(), ExecRequest{Command: "cmd"})
	if err != nil {
		t.Fatal(err)
	}
	if !res.Truncated || res.Stdout != "short" {
		t.Fatalf("result = %+v, want the recorded short output marked truncated", res)
	}
}

func TestUnknownStreamIsForwardedAsStdout(t *testing.T) {
	var got []chunk
	sink := newOutputSink(recordChunks(&got))
	sink.write(Stream("bogus"), "x")
	if len(got) != 1 || got[0] != (chunk{StreamStdout, "x"}) {
		t.Fatalf("streamed %v, want one stdout chunk", got)
	}
}

func TestSinkHoldsTheCapUnderConcurrentWriters(t *testing.T) {
	// The sink calls the callback one chunk at a time, so this counter needs no lock.
	// A race here would show up under the race detector.
	streamed := 0
	sink := newOutputSink(func(_ Stream, d string) { streamed += len(d) })
	piece := strings.Repeat("x", MaxOutputBytes/4)
	var wg sync.WaitGroup
	for _, stream := range []Stream{StreamStdout, StreamStderr} {
		for range 4 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				sink.write(stream, piece)
			}()
		}
	}
	wg.Wait()
	res := sink.result(0)
	if got := len(res.Stdout) + len(res.Stderr); got != MaxOutputBytes || streamed != MaxOutputBytes || !res.Truncated {
		t.Fatalf("kept %d, streamed %d, truncated %v; want %d, %d, true", got, streamed, res.Truncated, MaxOutputBytes, MaxOutputBytes)
	}
}
