package llm

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"
)

// maxStreamBytes caps one streamed reply, so a runaway model cannot fill memory.
// A stream cut off before its finish reason fails; one cut after it keeps the
// full reply.
const maxStreamBytes = 8 << 20

// Secret is a credential. Its formatting methods print a placeholder, so the
// value cannot reach a log through %v, %+v, %#v or log/slog.
type Secret string

func (Secret) String() string       { return "[redacted]" }
func (Secret) GoString() string     { return "[redacted]" }
func (Secret) LogValue() slog.Value { return slog.StringValue("[redacted]") }

// OpenAI talks to any OpenAI-compatible chat-completions endpoint. Its message
// roles are the same strings as Role, so messages map across unchanged.
type OpenAI struct {
	endpoint string
	apiKey   Secret
	client   *http.Client
}

var _ Provider = (*OpenAI)(nil)

// NewOpenAI builds an adapter for baseURL, which must pass ParseEndpoint. The
// client must set a timeout, because the caller's context alone lets a server
// hold a reply open indefinitely. The client is copied so that redirects are
// refused without changing the caller's.
func NewOpenAI(baseURL string, apiKey Secret, client *http.Client) (*OpenAI, error) {
	u, err := ParseEndpoint(baseURL)
	if err != nil {
		return nil, err
	}
	if apiKey == "" {
		return nil, errors.New("llm: API key is required")
	}
	if client == nil || client.Timeout <= 0 {
		return nil, errors.New("llm: HTTP client with a timeout is required")
	}
	refusing := *client
	refusing.CheckRedirect = func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}
	return &OpenAI{
		endpoint: strings.TrimSuffix(u.String(), "/") + "/chat/completions",
		apiKey:   apiKey,
		client:   &refusing,
	}, nil
}

// Complete sends the conversation and folds the streamed reply into one
// Response. A tool call must name an offered tool and carry a JSON object as
// its arguments; anything else is an error.
func (o *OpenAI) Complete(ctx context.Context, messages []Message, tools []ToolSchema, opts Options) (Response, error) {
	body, err := json.Marshal(chatRequest{
		Model:    opts.Model,
		Messages: wireMessages(messages),
		Tools:    wireTools(tools),
		Stream:   true,
	})
	if err != nil {
		return Response{}, fmt.Errorf("llm: encode request: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, o.endpoint, bytes.NewReader(body))
	if err != nil {
		return Response{}, fmt.Errorf("llm: build request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+string(o.apiKey))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "text/event-stream")

	resp, err := o.client.Do(req)
	if err != nil {
		return Response{}, fmt.Errorf("llm: request failed: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	// The status alone: the body may echo request data, so it is never returned.
	if resp.StatusCode != http.StatusOK {
		return Response{}, fmt.Errorf("llm: provider returned HTTP %d", resp.StatusCode)
	}
	return readStream(io.LimitReader(resp.Body, maxStreamBytes), opts.OnText, tools)
}

type chatRequest struct {
	Model    string        `json:"model"`
	Messages []wireMessage `json:"messages"`
	Tools    []wireTool    `json:"tools,omitempty"`
	Stream   bool          `json:"stream"`
}

type wireMessage struct {
	Role       string         `json:"role"`
	Content    string         `json:"content"`
	ToolCalls  []wireToolCall `json:"tool_calls,omitempty"`
	ToolCallID string         `json:"tool_call_id,omitempty"`
}

type wireToolCall struct {
	ID       string       `json:"id"`
	Type     string       `json:"type"`
	Function wireFunction `json:"function"`
}

type wireFunction struct {
	Name      string `json:"name"`
	Arguments string `json:"arguments"`
}

type wireTool struct {
	Type     string       `json:"type"`
	Function wireToolFunc `json:"function"`
}

type wireToolFunc struct {
	Name        string          `json:"name"`
	Description string          `json:"description"`
	Parameters  json.RawMessage `json:"parameters"`
}

func wireMessages(msgs []Message) []wireMessage {
	out := make([]wireMessage, 0, len(msgs))
	for _, m := range msgs {
		w := wireMessage{Role: string(m.Role), Content: m.Content, ToolCallID: m.ToolCallID}
		for _, c := range m.ToolCalls {
			args := string(c.Args)
			if args == "" {
				args = "{}"
			}
			w.ToolCalls = append(w.ToolCalls, wireToolCall{
				ID:       c.ID,
				Type:     "function",
				Function: wireFunction{Name: c.Name, Arguments: args},
			})
		}
		out = append(out, w)
	}
	return out
}

func wireTools(tools []ToolSchema) []wireTool {
	out := make([]wireTool, 0, len(tools))
	for _, t := range tools {
		out = append(out, wireTool{
			Type:     "function",
			Function: wireToolFunc(t), // same fields as ToolSchema, so a new field breaks the build here
		})
	}
	return out
}

type streamChunk struct {
	Choices []streamChoice `json:"choices"`
	// Error marks a provider failure sent inside the stream. Its fields are never
	// read, so the provider's message cannot reach a caller.
	Error *streamError `json:"error"`
}

type streamError struct{}

type streamChoice struct {
	Delta        streamDelta `json:"delta"`
	FinishReason string      `json:"finish_reason"`
}

type streamDelta struct {
	Content   string           `json:"content"`
	ToolCalls []streamToolCall `json:"tool_calls"`
}

type streamToolCall struct {
	Index    int          `json:"index"`
	ID       string       `json:"id"`
	Function wireFunction `json:"function"`
}

// pendingCall collects one tool call whose fields arrive in fragments.
type pendingCall struct {
	id, name string
	args     strings.Builder
}

// readStream folds server-sent events into one Response. onText, when set,
// gets each text fragment as it arrives. tools lists the calls the model may make.
func readStream(r io.Reader, onText func(string), tools []ToolSchema) (Response, error) {
	var (
		text   strings.Builder
		calls  []*pendingCall
		finish string
	)
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64<<10), maxStreamBytes)
	for sc.Scan() {
		data, ok := strings.CutPrefix(sc.Text(), "data:")
		if !ok {
			continue
		}
		data = strings.TrimSpace(data)
		if data == "[DONE]" {
			break
		}
		var chunk streamChunk
		if err := json.Unmarshal([]byte(data), &chunk); err != nil {
			return Response{}, errors.New("llm: malformed stream chunk")
		}
		if chunk.Error != nil {
			return Response{}, errors.New("llm: provider reported an error in the stream")
		}
		for _, choice := range chunk.Choices {
			if d := choice.Delta.Content; d != "" {
				text.WriteString(d)
				if onText != nil {
					onText(d)
				}
			}
			// Fragments are matched to calls by index, as OpenAI sends them. A server
			// that reuses one index for parallel calls is not supported (ADR 0003).
			for _, tc := range choice.Delta.ToolCalls {
				if tc.Index < 0 || tc.Index > len(calls) {
					return Response{}, errors.New("llm: tool call index out of order")
				}
				if tc.Index == len(calls) {
					calls = append(calls, &pendingCall{})
				}
				p := calls[tc.Index]
				if tc.ID != "" {
					p.id = tc.ID
				}
				if tc.Function.Name != "" {
					p.name = tc.Function.Name
				}
				p.args.WriteString(tc.Function.Arguments)
			}
			if choice.FinishReason != "" {
				finish = choice.FinishReason
			}
		}
	}
	if err := sc.Err(); err != nil {
		return Response{}, fmt.Errorf("llm: read stream: %w", err)
	}
	if finish == "" {
		return Response{}, errors.New("llm: stream ended before the reply finished")
	}
	stop, err := stopReason(finish)
	if err != nil {
		return Response{}, err
	}

	offered := make(map[string]bool, len(tools))
	for _, t := range tools {
		offered[t.Name] = true
	}
	out := Response{Content: text.String()}
	for i, c := range calls {
		args := c.args.String()
		if args == "" {
			args = "{}" // a zero-parameter tool may get no arguments at all
		}
		if !offered[c.name] {
			return Response{}, errors.New("llm: model called a tool that was not offered")
		}
		if !json.Valid([]byte(args)) || !strings.HasPrefix(strings.TrimSpace(args), "{") {
			return Response{}, errors.New("llm: tool call arguments are not a JSON object")
		}
		id := c.id
		if id == "" {
			id = fmt.Sprintf("call_%d", i) // a tool result must name its call, so make one up
		}
		out.ToolCalls = append(out.ToolCalls, ToolCall{ID: id, Name: c.name, Args: json.RawMessage(args)})
	}
	// Some compatible servers report "stop" on a reply that carries tool calls.
	if stop == StopEnd && len(out.ToolCalls) > 0 {
		stop = StopToolCalls
	}
	if (stop == StopToolCalls) != (len(out.ToolCalls) > 0) {
		return Response{}, errors.New("llm: finish reason does not match the tool calls")
	}
	out.StopReason = stop
	return out, nil
}

// stopReason maps the provider's finish reasons onto StopReason. Anything else,
// such as a content filter, is an error rather than a silent empty reply.
func stopReason(finish string) (StopReason, error) {
	switch finish {
	case "stop":
		return StopEnd, nil
	case "tool_calls":
		return StopToolCalls, nil
	case "length":
		return StopLength, nil
	default:
		// The provider's own text is not echoed: it can be large and is not ours to log.
		return "", errors.New("llm: unsupported finish reason")
	}
}
