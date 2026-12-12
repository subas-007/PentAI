package httpapi

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"

	"pentagi/backend/internal/auth"
	"pentagi/backend/internal/store"
	"pentagi/backend/internal/testdb"
)

const (
	testUser     = "admin"
	testPassword = "correct horse battery"
	testPeer     = "203.0.113.7:4444"
)

// freshDB returns an empty, migrated test database.
func freshDB(t *testing.T) *pgxpool.Pool {
	t.Helper()
	return testdb.Fresh(t, store.Up)
}

// newTestServer returns the server, its handler and the database pool. The
// server's cleanup goroutine is stopped when the test ends.
func newTestServer(t *testing.T, useTLS bool) (*Server, http.Handler, *pgxpool.Pool) {
	t.Helper()
	pool := freshDB(t)
	srv, err := NewServer(pool, useTLS, nil)
	if err != nil {
		t.Fatalf("NewServer() = %v", err)
	}
	t.Cleanup(srv.Close)
	return srv, srv.Handler(), pool
}

// addUser inserts an account directly, so each test controls must_change.
func addUser(t *testing.T, pool *pgxpool.Pool, username, password string, mustChange bool) {
	t.Helper()
	hash, err := auth.HashPassword(password)
	if err != nil {
		t.Fatalf("HashPassword() = %v", err)
	}
	if _, err := pool.Exec(context.Background(),
		`INSERT INTO users (username, password_hash, must_change_password) VALUES ($1, $2, $3)`,
		username, hash, mustChange); err != nil {
		t.Fatalf("insert user: %v", err)
	}
}

// send runs one request through h. cookie is a "name=value" pair, or "".
func send(h http.Handler, method, path, body, cookie string, headers map[string]string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.RemoteAddr = testPeer
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	if cookie != "" {
		req.Header.Set("Cookie", cookie)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

// sessionCookie returns the session cookie from a response as a "name=value" pair.
func sessionCookie(t *testing.T, rec *httptest.ResponseRecorder) string {
	t.Helper()
	for _, c := range rec.Result().Cookies() {
		if c.Name == sessionName {
			return c.Name + "=" + c.Value
		}
	}
	t.Fatalf("no %s cookie in the response", sessionName)
	return ""
}

// loginAs signs in and returns the session cookie, failing the test if the
// login does not succeed.
func loginAs(t *testing.T, h http.Handler, username, password string) string {
	t.Helper()
	body := `{"username":"` + username + `","password":"` + password + `"}`
	rec := send(h, http.MethodPost, "/api/v1/auth/login", body, "", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("login %s = %d, want 200: %s", username, rec.Code, rec.Body)
	}
	return sessionCookie(t, rec)
}

func TestEveryResponseCarriesSecurityHeaders(t *testing.T) {
	_, h, _ := newTestServer(t, true)

	rec := send(h, http.MethodGet, "/healthz", "", "", nil)
	want := map[string]string{
		"Content-Security-Policy":   "default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'",
		"X-Content-Type-Options":    "nosniff",
		"Referrer-Policy":           "no-referrer",
		"Strict-Transport-Security": "max-age=31536000",
	}
	for name, value := range want {
		if got := rec.Header().Get(name); got != value {
			t.Errorf("%s = %q, want %q", name, got, value)
		}
	}
}

// HSTS over plain HTTP would tell browsers to refuse the site, so it is omitted.
func TestHSTSIsOmittedWithoutTLS(t *testing.T) {
	_, h, _ := newTestServer(t, false)

	rec := send(h, http.MethodGet, "/healthz", "", "", nil)
	if got := rec.Header().Get("Strict-Transport-Security"); got != "" {
		t.Errorf("Strict-Transport-Security = %q over plain HTTP, want none", got)
	}
}

func TestAPIResponsesAreNotCached(t *testing.T) {
	_, h, _ := newTestServer(t, true)

	rec := send(h, http.MethodGet, "/api/v1/auth/me", "", "", nil)
	if got := rec.Header().Get("Cache-Control"); got != "no-store" {
		t.Errorf("Cache-Control = %q, want no-store", got)
	}
}

func TestHealthzReportsOK(t *testing.T) {
	_, h, _ := newTestServer(t, true)

	rec := send(h, http.MethodGet, "/healthz", "", "", nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"status":"ok"`) {
		t.Errorf("GET /healthz = %d %q, want 200 with status ok", rec.Code, rec.Body)
	}
}

func TestProtectedRouteRefusesAnonymousRequest(t *testing.T) {
	_, h, _ := newTestServer(t, true)

	rec := send(h, http.MethodGet, "/api/v1/auth/me", "", "", nil)
	if rec.Code != http.StatusUnauthorized {
		t.Errorf("anonymous GET /me = %d, want 401", rec.Code)
	}
}

// A cross-site browser request must not change state, even with valid credentials.
func TestCrossSiteStateChangeIsRejected(t *testing.T) {
	_, h, pool := newTestServer(t, true)
	addUser(t, pool, testUser, testPassword, false)

	body := `{"username":"admin","password":"correct horse battery"}`
	rec := send(h, http.MethodPost, "/api/v1/auth/login", body, "", map[string]string{"Sec-Fetch-Site": "cross-site"})
	if rec.Code != http.StatusForbidden {
		t.Errorf("cross-site login = %d, want 403", rec.Code)
	}
}

func TestRequestBodyIsCapped(t *testing.T) {
	_, h, _ := newTestServer(t, true)

	body := `{"username":"` + strings.Repeat("a", 5000) + `","password":"x"}`
	rec := send(h, http.MethodPost, "/api/v1/auth/login", body, "", nil)
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Errorf("oversized body = %d, want 413", rec.Code)
	}
}

func TestUnknownJSONFieldIsRejected(t *testing.T) {
	_, h, _ := newTestServer(t, true)

	body := `{"username":"admin","password":"x","role":"admin"}`
	rec := send(h, http.MethodPost, "/api/v1/auth/login", body, "", nil)
	if rec.Code != http.StatusBadRequest {
		t.Errorf("unknown field = %d, want 400", rec.Code)
	}
}

// A must-change account may only reach routes on the allow-list. A route
// registered with allowMustChange=false must refuse it with a machine-readable code.
func TestMustChangeGateBlocksRoutesOffTheAllowList(t *testing.T) {
	srv, _, pool := newTestServer(t, true)
	addUser(t, pool, testUser, testPassword, true)

	mux := http.NewServeMux()
	mux.Handle("POST /api/v1/auth/login", http.HandlerFunc(srv.login))
	mux.Handle("GET /api/v1/gated", srv.requireSession(false, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	h := srv.sessions.LoadAndSave(mux)
	cookie := loginAs(t, h, testUser, testPassword)

	rec := send(h, http.MethodGet, "/api/v1/gated", "", cookie, nil)
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), `"code":"must_change_password"`) {
		t.Errorf("gated route for must-change user = %d %q, want 403 with code must_change_password", rec.Code, rec.Body)
	}
}
