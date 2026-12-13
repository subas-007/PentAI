package tools

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"pentagi/backend/internal/llm"
	"pentagi/backend/internal/sandbox"
)

// Terminal runs one shell command in the flow's sandbox and returns its exit status and
// output (spec §7).
type Terminal struct {
	Sandbox sandbox.Sandbox
}

// Schema is the tool's name and arguments as the model sees them.
func (Terminal) Schema() llm.ToolSchema {
	return llm.ToolSchema{
		Name:        "terminal",
		Description: "Run one shell command in the flow's sandbox. The working directory is the flow's work volume.",
		Parameters: json.RawMessage(`{"type":"object","properties":{` +
			`"command":{"type":"string","description":"The command to run."},` +
			`"cwd":{"type":"string","description":"A directory under the work volume, optional."},` +
			`"timeout_s":{"type":"integer","minimum":1,"maximum":10800,"description":"Seconds before the command is stopped, optional."}},` +
			`"required":["command"]}`),
	}
}

// Run executes the command. A refusal by the sandbox is returned as an error, which the loop
// shows the model.
func (t Terminal) Run(ctx context.Context, args json.RawMessage) (string, error) {
	var a struct {
		Command  string `json:"command"`
		Cwd      string `json:"cwd"`
		TimeoutS int    `json:"timeout_s"`
	}
	if err := decode(args, &a); err != nil {
		return "", err
	}
	res, err := t.Sandbox.Exec(ctx, sandbox.ExecRequest{
		Command: a.Command,
		Cwd:     a.Cwd,
		Timeout: time.Duration(a.TimeoutS) * time.Second,
	})
	if err != nil {
		return "", err
	}
	out := fmt.Sprintf("exit %d\n%s", res.ExitCode, clip(res.Stdout))
	if res.Stderr != "" {
		out += "\nstderr:\n" + clip(res.Stderr)
	}
	return out, nil
}
