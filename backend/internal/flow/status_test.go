package flow

import (
	"errors"
	"testing"
)

// allowed is the complete set of moves. Every other pair is refused. Stopped is the pause:
// a stopped flow resumes to running. Finished and failed have no moves out.
var allowed = map[[2]Status]bool{
	{Created, Running}:  true,
	{Created, Stopped}:  true,
	{Running, Waiting}:  true,
	{Running, Finished}: true,
	{Running, Failed}:   true,
	{Running, Stopped}:  true,
	{Waiting, Running}:  true,
	{Waiting, Stopped}:  true,
	{Waiting, Failed}:   true,
	{Stopped, Running}:  true,
}

func TestEveryPairOfStatusesIsAllowedOrRefused(t *testing.T) {
	for _, from := range All {
		for _, to := range All {
			err := Check(from, to)
			want := allowed[[2]Status{from, to}]
			if (err == nil) != want {
				t.Errorf("Check(%s, %s) = %v; allowed = %v", from, to, err, want)
			}
			if err != nil && !errors.Is(err, ErrBadTransition) {
				t.Errorf("Check(%s, %s) = %v, want ErrBadTransition", from, to, err)
			}
		}
	}
}

func TestOnlyFinishedAndFailedAreTerminal(t *testing.T) {
	for _, s := range All {
		want := s == Finished || s == Failed
		if s.Terminal() != want {
			t.Errorf("%s.Terminal() = %v, want %v", s, s.Terminal(), want)
		}
	}
}

func TestParseAcceptsOnlyTheSpecStatuses(t *testing.T) {
	for _, s := range All {
		got, err := Parse(string(s))
		if err != nil || got != s {
			t.Errorf("Parse(%q) = %q, %v; want the status back", s, got, err)
		}
	}
	for _, bad := range []string{"", "RUNNING", "paused", "done"} {
		if _, err := Parse(bad); !errors.Is(err, ErrUnknownStatus) {
			t.Errorf("Parse(%q) = %v, want ErrUnknownStatus", bad, err)
		}
	}
}
