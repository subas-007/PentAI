package auth

import (
	"context"
	"errors"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"
)

const newPassword = "a fresh passphrase 2026"

// userIDByName reads the stored id, which the password and session tests need.
func userIDByName(t *testing.T, pool *pgxpool.Pool, username string) string {
	t.Helper()
	var id string
	if err := pool.QueryRow(context.Background(),
		`SELECT id::text FROM users WHERE username = $1`, username).Scan(&id); err != nil {
		t.Fatalf("reading id for %q: %v", username, err)
	}
	return id
}

func TestChangePasswordReplacesHashAndClearsMustChange(t *testing.T) {
	pool := freshDB(t)
	addUser(t, pool, "admin", testPassword)
	id := userIDByName(t, pool, "admin")

	version, err := ChangePassword(context.Background(), pool, id, testPassword, newPassword, loginIP)
	if err != nil {
		t.Fatalf("ChangePassword() = %v", err)
	}
	if version != 2 {
		t.Errorf("session version = %d, want 2 (bumped from 1)", version)
	}
	hash := storedHash(t, pool, "admin")
	if ok, _ := VerifyPassword(newPassword, hash); !ok {
		t.Error("the new password does not verify")
	}
	if ok, _ := VerifyPassword(testPassword, hash); ok {
		t.Error("the old password still verifies")
	}
	var mustChange bool
	if err := pool.QueryRow(context.Background(),
		`SELECT must_change_password FROM users WHERE id = $1::uuid`, id).Scan(&mustChange); err != nil {
		t.Fatalf("reading must_change_password: %v", err)
	}
	if mustChange {
		t.Error("must_change_password is still true after a change")
	}
}

func TestChangePasswordRefusesWrongCurrentPassword(t *testing.T) {
	pool := freshDB(t)
	addUser(t, pool, "admin", testPassword)
	id := userIDByName(t, pool, "admin")

	_, err := ChangePassword(context.Background(), pool, id, "not the current one", newPassword, loginIP)
	if !errors.Is(err, ErrInvalidCredentials) {
		t.Errorf("wrong current password error = %v, want ErrInvalidCredentials", err)
	}
	if ok, _ := VerifyPassword(testPassword, storedHash(t, pool, "admin")); !ok {
		t.Error("the stored password changed despite the refusal")
	}
	if n := auditCount(t, pool, "auth.password.change", "failure"); n != 1 {
		t.Errorf("auth.password.change failure rows = %d, want 1", n)
	}
}

func TestChangePasswordRefusesWeakNewPasswordWithoutChanging(t *testing.T) {
	pool := freshDB(t)
	addUser(t, pool, "admin", testPassword)
	id := userIDByName(t, pool, "admin")

	_, err := ChangePassword(context.Background(), pool, id, testPassword, "short", loginIP)
	if !errors.Is(err, ErrPasswordPolicy) {
		t.Errorf("weak new password error = %v, want ErrPasswordPolicy", err)
	}
	if ok, _ := VerifyPassword(testPassword, storedHash(t, pool, "admin")); !ok {
		t.Error("the stored password changed despite the policy refusal")
	}
}

func TestChangePasswordAuditsSuccess(t *testing.T) {
	pool := freshDB(t)
	addUser(t, pool, "admin", testPassword)
	id := userIDByName(t, pool, "admin")

	if _, err := ChangePassword(context.Background(), pool, id, testPassword, newPassword, loginIP); err != nil {
		t.Fatalf("ChangePassword() = %v", err)
	}
	if n := auditCount(t, pool, "auth.password.change", "success"); n != 1 {
		t.Errorf("auth.password.change success rows = %d, want 1", n)
	}
}

func TestUserByIDReturnsAccountState(t *testing.T) {
	pool := freshDB(t)
	addUser(t, pool, "admin", testPassword)
	id := userIDByName(t, pool, "admin")

	user, err := UserByID(context.Background(), pool, id)
	if err != nil {
		t.Fatalf("UserByID() = %v", err)
	}
	if user.Username != "admin" || !user.MustChangePassword || user.SessionVersion != 1 {
		t.Errorf("UserByID() = %+v, want admin, must change, session version 1", user)
	}
}

// Unknown and malformed ids must never be mistaken for a real account.
func TestUserByIDRefusesUnknownAndMalformedIDs(t *testing.T) {
	pool := freshDB(t)
	ctx := context.Background()

	if _, err := UserByID(ctx, pool, "00000000-0000-0000-0000-000000000000"); !errors.Is(err, ErrUnknownUser) {
		t.Errorf("unknown id error = %v, want ErrUnknownUser", err)
	}
	if _, err := UserByID(ctx, pool, "not-a-uuid"); err == nil {
		t.Error("malformed id: error = nil, want an error")
	}
}

// Changing to the password that is already set changes nothing, so it is refused.
func TestChangePasswordRefusesANewPasswordThatIsTheCurrentOne(t *testing.T) {
	pool := freshDB(t)
	addUser(t, pool, "admin", testPassword)
	id := userIDByName(t, pool, "admin")

	_, err := ChangePassword(context.Background(), pool, id, testPassword, testPassword, loginIP)
	if !errors.Is(err, ErrPasswordUnchanged) {
		t.Errorf("same password error = %v, want ErrPasswordUnchanged", err)
	}
	if ok, _ := VerifyPassword(testPassword, storedHash(t, pool, "admin")); !ok {
		t.Error("the password changed despite the refusal")
	}
}

// A stolen session must not guess the current password without limit: wrong
// current passwords count toward the same lockout as sign-in.
func TestChangePasswordCountsWrongCurrentPasswordsTowardLockout(t *testing.T) {
	pool := freshDB(t)
	addUser(t, pool, "admin", testPassword)
	id := userIDByName(t, pool, "admin")
	ctx := context.Background()

	for i := 0; i < maxFailedLogins; i++ {
		if _, err := ChangePassword(ctx, pool, id, "not the current one", newPassword, loginIP); !errors.Is(err, ErrInvalidCredentials) {
			t.Fatalf("wrong current password %d = %v, want ErrInvalidCredentials", i+1, err)
		}
	}
	if _, err := ChangePassword(ctx, pool, id, testPassword, newPassword, loginIP); !errors.Is(err, ErrInvalidCredentials) {
		t.Errorf("correct current password while locked = %v, want ErrInvalidCredentials", err)
	}
}
