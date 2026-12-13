package sandbox

import (
	"strings"
	"sync"
	"unicode/utf8"
)

// MaxOutputBytes caps the output one exec may produce, across stdout and stderr
// together. Output past the cap is dropped and the result is marked truncated,
// so a chatty or looping tool cannot fill memory or the stream.
const MaxOutputBytes = 1 << 20

// outputSink forwards output as it is produced and keeps what it forwarded. Every
// sandbox implementation writes through it, so the cap holds for all of them. It is
// safe for concurrent writers, and it calls the callback one chunk at a time.
type outputSink struct {
	mu        sync.Mutex
	on        func(Stream, string)
	budget    int
	truncated bool
	stdout    strings.Builder
	stderr    strings.Builder
}

func newOutputSink(on func(Stream, string)) *outputSink {
	return &outputSink{on: on, budget: MaxOutputBytes}
}

// write forwards data on stream, cut to whatever budget is left. A cut never
// splits a multi-byte character. Any stream other than stderr is recorded and
// forwarded as stdout, so the callback only ever sees the two real names.
func (s *outputSink) write(stream Stream, data string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(data) > s.budget {
		cut := s.budget
		for cut > 0 && !utf8.RuneStart(data[cut]) {
			cut--
		}
		data = data[:cut]
		s.truncated = true
	}
	if data == "" {
		return
	}
	s.budget -= len(data)
	if stream == StreamStderr {
		s.stderr.WriteString(data)
	} else {
		stream = StreamStdout
		s.stdout.WriteString(data)
	}
	if s.on != nil {
		s.on(stream, data)
	}
}

func (s *outputSink) result(exitCode int) ExecResult {
	s.mu.Lock()
	defer s.mu.Unlock()
	return ExecResult{
		Stdout:    s.stdout.String(),
		Stderr:    s.stderr.String(),
		ExitCode:  exitCode,
		Truncated: s.truncated,
	}
}
