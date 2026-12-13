package tools

import (
	"context"
	"encoding/json"
	"strings"

	"pentagi/backend/internal/llm"
	"pentagi/backend/internal/sandbox"
)

// File reads, writes, lists and deletes files in the flow's work volume (spec §7).
type File struct {
	Sandbox sandbox.Sandbox
}

// Schema is the tool's name and arguments as the model sees them.
func (File) Schema() llm.ToolSchema {
	return llm.ToolSchema{
		Name:        "file",
		Description: "Read, write, list or delete files in the flow's work volume. Paths are relative to it.",
		Parameters: json.RawMessage(`{"type":"object","properties":{` +
			`"op":{"type":"string","enum":["read","write","list","delete"]},` +
			`"path":{"type":"string","description":"A relative path. Omit it to list the work volume."},` +
			`"content":{"type":"string","description":"The text to write, for write only."}},` +
			`"required":["op"]}`),
	}
}

// Run performs the operation. A read returns the file's text, a list returns one entry per
// line, and a write or delete returns a short confirmation.
func (f File) Run(ctx context.Context, args json.RawMessage) (string, error) {
	var a struct {
		Op      string `json:"op"`
		Path    string `json:"path"`
		Content string `json:"content"`
	}
	if err := decode(args, &a); err != nil {
		return "", err
	}
	res, err := f.Sandbox.File(ctx, sandbox.FileRequest{
		Op:      sandbox.FileOp(a.Op),
		Path:    a.Path,
		Content: []byte(a.Content),
	})
	if err != nil {
		return "", err
	}
	switch sandbox.FileOp(a.Op) {
	case sandbox.FileRead:
		return clip(string(res.Content)), nil
	case sandbox.FileList:
		return clip(strings.Join(res.Entries, "\n")), nil
	}
	return "ok", nil
}
