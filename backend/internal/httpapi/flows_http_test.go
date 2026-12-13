package httpapi

import (
	"bufio"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"pentagi/backend/internal/engine"
	"pentagi/backend/internal/flowstore"
	"pentagi/backend/internal/llm"
	"pentagi/backend/internal/sandbox"
)

// flowServer returns a server with flows attached: a scripted model and a replay sandbox.
func flowServer(t *testing.T, script ...llm.Response) (http.Handler, *pgxpool.Pool) {
	t.Helper()
	pool := freshDB(t)
	srv, err := NewServer(pool, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(srv.Close)
	s := flowstore.New(pool)
	open := func(context.Context, string, []string) (sandbox.Sandbox, func(context.Context) error, error) {
		return sandbox.NewReplay(map[string]sandbox.ExecResult{"nmap -sT 10.0.0.5": {Stdout: "80/tcp open\n"}}),
			func(context.Context) error { return nil }, nil
	}
	srv.AttachFlows(s, engine.New(s, llm.NewMock(script...), func(string) string { return "model" }, open))
	addUser(t, pool, "alice", "correct horse battery", false)
	addUser(t, pool, "bob", "correct horse battery", false)
	return srv.Handler(), pool
}

// flowBody is a valid create request whose engagement window contains now.
func flowBody(t *testing.T, acknowledged bool) string {
	t.Helper()
	now := time.Now().UTC()
	raw, err := json.Marshal(map[string]any{
		"objective":            "Map the lab",
		"scope":                []string{"10.0.0.5"},
		"rules_of_engagement":  "Lab only.",
		"engagement_starts_at": now.Add(-time.Hour).Format(time.RFC3339),
		"engagement_ends_at":   now.Add(time.Hour).Format(time.RFC3339),
		"acknowledged":         acknowledged,
	})
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

// createFlowAs creates a flow for user and returns its ID.
func createFlowAs(t *testing.T, h http.Handler, cookie string) string {
	t.Helper()
	rec := send(h, http.MethodPost, "/api/v1/flows", flowBody(t, true), cookie, nil)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create = %d: %s", rec.Code, rec.Body)
	}
	var f struct {
		ID     string `json:"id"`
		Status string `json:"status"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &f); err != nil || f.Status != "created" {
		t.Fatalf("created flow = %s, %v", rec.Body, err)
	}
	return f.ID
}

func TestCreatingAFlowNeedsTheAcknowledgement(t *testing.T) {
	h, _ := flowServer(t)
	cookie := loginAs(t, h, "alice", "correct horse battery")
	if rec := send(h, http.MethodPost, "/api/v1/flows", flowBody(t, false), cookie, nil); rec.Code != http.StatusBadRequest {
		t.Fatalf("create without the acknowledgement = %d, want 400", rec.Code)
	}
}

func TestAnotherUserCannotReadOrStartAFlow(t *testing.T) {
	h, _ := flowServer(t)
	alice := loginAs(t, h, "alice", "correct horse battery")
	bob := loginAs(t, h, "bob", "correct horse battery")
	id := createFlowAs(t, h, alice)
	if rec := send(h, http.MethodGet, "/api/v1/flows/"+id, "", bob, nil); rec.Code != http.StatusNotFound {
		t.Errorf("bob reading alice's flow = %d, want 404", rec.Code)
	}
	if rec := send(h, http.MethodPost, "/api/v1/flows/"+id+"/start", "", bob, nil); rec.Code != http.StatusNotFound {
		t.Errorf("bob starting alice's flow = %d, want 404", rec.Code)
	}
	if rec := send(h, http.MethodGet, "/api/v1/flows/"+id+"/events", "", bob, nil); rec.Code != http.StatusNotFound {
		t.Errorf("bob streaming alice's events = %d, want 404", rec.Code)
	}
	if rec := send(h, http.MethodGet, "/api/v1/flows", "", bob, nil); rec.Code != http.StatusOK || strings.TrimSpace(rec.Body.String()) != "[]" {
		t.Errorf("bob's flow list = %d %s, want 200 []", rec.Code, rec.Body)
	}
}

func TestStoppingAFlowThatIsNotRunningIsAConflict(t *testing.T) {
	h, _ := flowServer(t)
	cookie := loginAs(t, h, "alice", "correct horse battery")
	id := createFlowAs(t, h, cookie)
	if rec := send(h, http.MethodPost, "/api/v1/flows/"+id+"/stop", "", cookie, nil); rec.Code != http.StatusConflict {
		t.Fatalf("stop on a created flow = %d, want 409", rec.Code)
	}
}

// Without an engine the flow routes say so. They do not pretend to run a flow.
func TestFlowRoutesAreUnavailableWithoutAnEngine(t *testing.T) {
	pool := freshDB(t)
	srv, err := NewServer(pool, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(srv.Close)
	addUser(t, pool, "alice", "correct horse battery", false)
	h := srv.Handler()
	cookie := loginAs(t, h, "alice", "correct horse battery")
	if rec := send(h, http.MethodPost, "/api/v1/flows", flowBody(t, true), cookie, nil); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("create without an engine = %d, want 503", rec.Code)
	}
}

// Input the engine would act on is refused before it gets there.
func TestBadFlowInputIsRefusedBeforeTheEngine(t *testing.T) {
	h, _ := flowServer(t)
	cookie := loginAs(t, h, "alice", "correct horse battery")
	id := createFlowAs(t, h, cookie)
	if rec := send(h, http.MethodPost, "/api/v1/approvals/"+id, `{"decision":"maybe"}`, cookie, nil); rec.Code != http.StatusBadRequest {
		t.Errorf("approval with decision maybe = %d, want 400", rec.Code)
	}
	if rec := send(h, http.MethodPost, "/api/v1/flows/"+id+"/answer", `{"text":"  "}`, cookie, nil); rec.Code != http.StatusBadRequest {
		t.Errorf("blank answer = %d, want 400", rec.Code)
	}
	if rec := send(h, http.MethodGet, "/api/v1/flows/"+id+"/events?after=-1", "", cookie, nil); rec.Code != http.StatusBadRequest {
		t.Errorf("negative event cursor = %d, want 400", rec.Code)
	}
}

func TestLastEventIDReadsTheCursorOrRefusesGarbage(t *testing.T) {
	cases := []struct {
		name, header, query string
		want                int64
		wantBad             bool
	}{
		{name: "new stream", want: 0},
		{name: "reconnect header", header: "42", want: 42},
		{name: "query parameter", query: "7", want: 7},
		{name: "header wins over query", header: "9", query: "3", want: 9},
		{name: "negative", header: "-1", wantBad: true},
		{name: "not a number", query: "abc", wantBad: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodGet, "/api/v1/flows/x/events?after="+tc.query, nil)
			if tc.header != "" {
				r.Header.Set("Last-Event-ID", tc.header)
			}
			got, ok := lastEventID(r)
			if ok == tc.wantBad || got != tc.want {
				t.Fatalf("lastEventID = %d, %v; want %d, bad=%v", got, ok, tc.want, tc.wantBad)
			}
		})
	}
}

// Flow routes sit behind the session check like every other route.
func TestFlowRoutesNeedASession(t *testing.T) {
	h, _ := flowServer(t)
	if rec := send(h, http.MethodGet, "/api/v1/flows", "", "", nil); rec.Code != http.StatusUnauthorized {
		t.Fatalf("list without a session = %d, want 401", rec.Code)
	}
}

// A started flow runs to its end, and its events stream over SSE while it does.
func TestAStartedFlowStreamsItsEvents(t *testing.T) {
	script := []llm.Response{
		{ToolCalls: []llm.ToolCall{{ID: "p1", Name: "subtask_list", Args: json.RawMessage(`{"op":"add","goal":"Scan","role":"pentester"}`)}}, StopReason: llm.StopToolCalls},
		{Content: "planned", StopReason: llm.StopEnd},
		{ToolCalls: []llm.ToolCall{{ID: "s1", Name: "terminal", Args: json.RawMessage(`{"command":"nmap -sT 10.0.0.5"}`)}}, StopReason: llm.StopToolCalls},
		{Content: "port 80 open", StopReason: llm.StopEnd},
	}
	h, _ := flowServer(t, script...)
	cookie := loginAs(t, h, "alice", "correct horse battery")
	id := createFlowAs(t, h, cookie)
	if rec := send(h, http.MethodPost, "/api/v1/flows/"+id+"/start", "", cookie, nil); rec.Code != http.StatusAccepted {
		t.Fatalf("start = %d: %s", rec.Code, rec.Body)
	}
	deadline := time.Now().Add(15 * time.Second)
	for {
		rec := send(h, http.MethodGet, "/api/v1/flows/"+id, "", cookie, nil)
		if strings.Contains(rec.Body.String(), `"status":"finished"`) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("flow did not finish: %s", rec.Body)
		}
		time.Sleep(20 * time.Millisecond)
	}

	ts := httptest.NewServer(h)
	defer ts.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL+"/api/v1/flows/"+id+"/events", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Cookie", cookie)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if ct := resp.Header.Get("Content-Type"); !strings.HasPrefix(ct, "text/event-stream") {
		t.Fatalf("content type = %q, want an event stream", ct)
	}
	sawStatus, sawMessage := false, false
	scanner := bufio.NewScanner(resp.Body)
	for scanner.Scan() {
		line := scanner.Text()
		if line == "event: status" {
			sawStatus = true
		}
		if line == "event: message" {
			sawMessage = true
		}
		if sawStatus && sawMessage {
			break
		}
	}
	if !sawStatus || !sawMessage {
		t.Fatalf("stream lacked status or message events (status=%v message=%v)", sawStatus, sawMessage)
	}
}
