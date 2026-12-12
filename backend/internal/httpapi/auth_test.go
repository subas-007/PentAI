package httpapi

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"
)

func TestLoginSetsHardenedSessionCookie(t *testing.T) {
	_, h, pool := newTestServer(t, true)
	addUser(t, pool, testUser, testPassword, false)

	rec := send(h, http.MethodPost, "/api/v1/auth/login",
		`{"username":"admin","password":"correct horse battery"}`, "", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("login = %d, want 200: %s", rec.Code, rec.Body)
	}
	cookies := rec.Result().Cookies()
	if len(cookies) != 1 {
		t.Fatalf("cookies = %d, want 1", len(cookies))
	}
	c := cookies[0]
	if c.Name != sessionName || !c.HttpOnly || !c.Secure || c.Path != "/" || c.SameSite != http.SameSiteStrictMode {
		t.Errorf("session cookie = name %q httponly %v secure %v path %q samesite %v; want the __Host- hardened cookie",
			c.Name, c.HttpOnly, c.Secure, c.Path, c.SameSite)
	}
}

// Wrong password and unknown user must look identical to the client.
func TestLoginRejectsWrongPasswordAndUnknownUserIdentically(t *testing.T) {
	_, h, pool := newTestServer(t, true)
	addUser(t, pool, testUser, testPassword, false)

	wrong := send(h, http.MethodPost, "/api/v1/auth/login", `{"username":"admin","password":"wrong password here"}`, "", nil)
	unknown := send(h, http.MethodPost, "/api/v1/auth/login", `{"username":"nobody","password":"wrong password here"}`, "", nil)
	if wrong.Code != http.StatusUnauthorized || unknown.Code != http.StatusUnauthorized {
		t.Fatalf("wrong = %d, unknown = %d; want both 401", wrong.Code, unknown.Code)
	}
	if wrong.Body.String() != unknown.Body.String() {
		t.Errorf("responses differ: %q vs %q", wrong.Body, unknown.Body)
	}
}

func TestMeReturnsTheSignedInUser(t *testing.T) {
	_, h, pool := newTestServer(t, true)
	addUser(t, pool, testUser, testPassword, false)
	cookie := loginAs(t, h, testUser, testPassword)

	rec := send(h, http.MethodGet, "/api/v1/auth/me", "", cookie, nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"username":"admin"`) {
		t.Errorf("GET /me = %d %q, want 200 for admin", rec.Code, rec.Body)
	}
}

func TestLogoutEndsTheSession(t *testing.T) {
	_, h, pool := newTestServer(t, true)
	addUser(t, pool, testUser, testPassword, false)
	cookie := loginAs(t, h, testUser, testPassword)

	if rec := send(h, http.MethodPost, "/api/v1/auth/logout", "", cookie, nil); rec.Code != http.StatusNoContent {
		t.Fatalf("logout = %d, want 204", rec.Code)
	}
	if rec := send(h, http.MethodGet, "/api/v1/auth/me", "", cookie, nil); rec.Code != http.StatusUnauthorized {
		t.Errorf("GET /me after logout = %d, want 401", rec.Code)
	}
}

// Deleting an account must end its sessions at once.
func TestSessionIsRejectedAfterTheAccountIsDeleted(t *testing.T) {
	_, h, pool := newTestServer(t, true)
	addUser(t, pool, testUser, testPassword, false)
	cookie := loginAs(t, h, testUser, testPassword)

	if _, err := pool.Exec(context.Background(), `DELETE FROM users`); err != nil {
		t.Fatalf("delete user: %v", err)
	}
	if rec := send(h, http.MethodGet, "/api/v1/auth/me", "", cookie, nil); rec.Code != http.StatusUnauthorized {
		t.Errorf("GET /me for a deleted account = %d, want 401", rec.Code)
	}
}

func TestPasswordChangeNeedsASession(t *testing.T) {
	_, h, _ := newTestServer(t, true)

	rec := send(h, http.MethodPost, "/api/v1/auth/password", `{"current":"x","new":"y"}`, "", nil)
	if rec.Code != http.StatusUnauthorized {
		t.Errorf("anonymous password change = %d, want 401", rec.Code)
	}
}

func TestPasswordChangeRequiresTheCurrentPassword(t *testing.T) {
	_, h, pool := newTestServer(t, true)
	addUser(t, pool, testUser, testPassword, true)
	cookie := loginAs(t, h, testUser, testPassword)

	rec := send(h, http.MethodPost, "/api/v1/auth/password",
		`{"current":"not the current one","new":"a fresh passphrase 2026"}`, cookie, nil)
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), `"code":"current_password_incorrect"`) {
		t.Errorf("wrong current password = %d %q, want 400 naming the current password", rec.Code, rec.Body)
	}
}

func TestPasswordChangeRejectsAWeakNewPassword(t *testing.T) {
	_, h, pool := newTestServer(t, true)
	addUser(t, pool, testUser, testPassword, true)
	cookie := loginAs(t, h, testUser, testPassword)

	rec := send(h, http.MethodPost, "/api/v1/auth/password",
		`{"current":"correct horse battery","new":"short"}`, cookie, nil)
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), `"code":"password_policy"`) {
		t.Errorf("weak new password = %d %q, want 400 naming the policy", rec.Code, rec.Body)
	}
}

// After a change the caller stays signed in with a cleared flag, while every
// other session for the account stops working.
func TestPasswordChangeClearsMustChangeAndEndsOtherSessions(t *testing.T) {
	_, h, pool := newTestServer(t, true)
	addUser(t, pool, testUser, testPassword, true)
	current := loginAs(t, h, testUser, testPassword)
	other := loginAs(t, h, testUser, testPassword)

	rec := send(h, http.MethodPost, "/api/v1/auth/password",
		`{"current":"correct horse battery","new":"a fresh passphrase 2026"}`, current, nil)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("password change = %d %q, want 204", rec.Code, rec.Body)
	}
	// The change rotates the token, so the caller continues with the new cookie.
	rotated := sessionCookie(t, rec)
	if rotated == current {
		t.Error("session token was not rotated on password change")
	}
	if rec := send(h, http.MethodGet, "/api/v1/auth/me", "", other, nil); rec.Code != http.StatusUnauthorized {
		t.Errorf("other session after password change = %d, want 401", rec.Code)
	}
	me := send(h, http.MethodGet, "/api/v1/auth/me", "", rotated, nil)
	if me.Code != http.StatusOK || !strings.Contains(me.Body.String(), `"must_change_password":false`) {
		t.Errorf("current session after change = %d %q, want 200 with must_change_password false", me.Code, me.Body)
	}
}

// The same password is refused, with a code, so the UI can say why.
func TestPasswordChangeRefusesTheSamePassword(t *testing.T) {
	_, h, pool := newTestServer(t, true)
	addUser(t, pool, testUser, testPassword, true)
	cookie := loginAs(t, h, testUser, testPassword)

	rec := send(h, http.MethodPost, "/api/v1/auth/password",
		`{"current":"correct horse battery","new":"correct horse battery"}`, cookie, nil)
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), `"code":"password_unchanged"`) {
		t.Errorf("same password = %d %q, want 400 with code password_unchanged", rec.Code, rec.Body)
	}
}

// The audit trail must show who signed out, and when a session was cut off.
func countAudit(t *testing.T, pool *pgxpool.Pool, action, outcome string) int {
	t.Helper()
	var n int
	if err := pool.QueryRow(context.Background(),
		`SELECT count(*) FROM audit_events WHERE action = $1 AND outcome = $2`, action, outcome).Scan(&n); err != nil {
		t.Fatalf("counting audit rows: %v", err)
	}
	return n
}

func TestLogoutIsAudited(t *testing.T) {
	_, h, pool := newTestServer(t, true)
	addUser(t, pool, testUser, testPassword, false)
	cookie := loginAs(t, h, testUser, testPassword)

	if rec := send(h, http.MethodPost, "/api/v1/auth/logout", "", cookie, nil); rec.Code != http.StatusNoContent {
		t.Fatalf("logout = %d, want 204", rec.Code)
	}
	if n := countAudit(t, pool, "auth.logout", "success"); n != 1 {
		t.Errorf("auth.logout rows = %d, want 1", n)
	}
}

func TestRevokedSessionIsAudited(t *testing.T) {
	_, h, pool := newTestServer(t, true)
	addUser(t, pool, testUser, testPassword, false)
	cookie := loginAs(t, h, testUser, testPassword)
	if _, err := pool.Exec(context.Background(), `DELETE FROM users`); err != nil {
		t.Fatalf("delete user: %v", err)
	}

	if rec := send(h, http.MethodGet, "/api/v1/auth/me", "", cookie, nil); rec.Code != http.StatusUnauthorized {
		t.Fatalf("GET /me for a deleted account = %d, want 401", rec.Code)
	}
	if n := countAudit(t, pool, "auth.session.revoked", "failure"); n != 1 {
		t.Errorf("auth.session.revoked rows = %d, want 1", n)
	}
}

// Deny by default: every route not marked public must refuse an anonymous request.
// The public set is pinned here too, so opening a route is a deliberate, reviewed change.
func TestEveryRouteExceptThePublicOnesRequiresASession(t *testing.T) {
	srv, h, _ := newTestServer(t, true)

	wantPublic := map[string]bool{"GET /healthz": true, "POST /api/v1/auth/login": true}
	for _, rt := range srv.routes() {
		if rt.public != wantPublic[rt.pattern] {
			t.Errorf("%s public = %v, want %v", rt.pattern, rt.public, wantPublic[rt.pattern])
		}
		if rt.public {
			continue
		}
		method, path, _ := strings.Cut(rt.pattern, " ")
		rec := send(h, method, path, "", "", nil)
		if rec.Code != http.StatusUnauthorized {
			t.Errorf("anonymous %s = %d, want 401", rt.pattern, rec.Code)
		}
	}
}
