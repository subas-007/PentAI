// Package tools holds the functions the agent roles call (spec §7). The execution tools run
// only inside the flow's sandbox. The gate decides, before each call runs, whether it runs,
// waits for a person, or is refused.
package tools

import (
	"bytes"
	"encoding/json"
	"fmt"
	"unicode/utf8"
)

// maxModelBytes caps what one tool result shows the model, so one noisy command cannot fill
// its context. The full output is not kept yet: raw output storage arrives with flow storage.
const maxModelBytes = 8 << 10

// clip cuts s to what the model may read, at a character boundary, and says it was cut.
func clip(s string) string {
	if len(s) <= maxModelBytes {
		return s
	}
	cut := maxModelBytes
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + "\n[output truncated]"
}

// decode reads a tool's arguments. Unknown fields are refused, so a misspelt argument is an
// error the model sees, not a silent default.
func decode(args json.RawMessage, v any) error {
	dec := json.NewDecoder(bytes.NewReader(args))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return fmt.Errorf("bad arguments: %w", err)
	}
	return nil
}
