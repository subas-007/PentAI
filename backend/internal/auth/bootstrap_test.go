package auth

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"

	"pentagi/backend/internal/store"
	"pentagi/backend/internal/testdb"
)

// freshDB migrates the schema, empties the tables these tests use, and
// returns a pool on the database.
func freshDB(t *testing.T) *pgxpool.Pool {
	t.Helper()
	databaseURL := testdb.URL(t)
	if err := store.Up(databaseURL); err != nil {
		t.Fatalf("store.Up() = %v", err)
	}
	pool := testdb.Pool(t, databaseURL)
	if _, err := pool.Exec(context.Background(), `TRUNCATE users, sessions, audit_events`); err != nil {
		t.Fatalf("TRUNCATE = %v", err)
	}
	return pool
}

func countRows(t *testing.T, pool *pgxpool.Pool, table string) int {
	t.Helper()
	var n int
	if err := pool.QueryRow(context.Background(), fmt.Sprintf("SELECT count(*) FROM %s", table)).Scan(&n); err != nil {
		t.Fatalf("count %s: %v", table, err)
	}
	return n
}

func storedHash(t *testing.T, pool *pgxpool.Pool, username string) string {
	t.Helper()
	var hash string
	if err := pool.QueryRow(context.Background(), `SELECT password_hash FROM users WHERE username = $1`, username).Scan(&hash); err != nil {
		t.Fatalf("reading hash for %q: %v", username, err)
	}
	return hash
}

func TestBootstrapCreatesFirstAdminWhoMustChangePassword(t *testing.T) {
	pool := freshDB(t)
	ctx := context.Background()

	created, err := BootstrapAdmin(ctx, pool, "admin", testPassword)
	if err != nil || !created {
		t.Fatalf("BootstrapAdmin() = %v, %v; want true, nil", created, err)
	}
	var mustChange bool
	if err := pool.QueryRow(ctx, `SELECT must_change_password FROM users WHERE username = 'admin'`).Scan(&mustChange); err != nil {
		t.Fatalf("reading must_change_password: %v", err)
	}
	if !mustChange {
		t.Error("must_change_password = false, want true for the bootstrap admin")
	}
	if ok, err := VerifyPassword(testPassword, storedHash(t, pool, "admin")); err != nil || !ok {
		t.Errorf("stored hash does not verify the bootstrap password: %v, %v", ok, err)
	}
}

func TestBootstrapAuditsTheCreation(t *testing.T) {
	pool := freshDB(t)

	if _, err := BootstrapAdmin(context.Background(), pool, "admin", testPassword); err != nil {
		t.Fatalf("BootstrapAdmin() = %v", err)
	}
	var n int
	if err := pool.QueryRow(context.Background(),
		`SELECT count(*) FROM audit_events WHERE action = 'auth.bootstrap' AND outcome = 'success' AND actor = 'admin'`).Scan(&n); err != nil {
		t.Fatalf("reading audit: %v", err)
	}
	if n != 1 {
		t.Errorf("auth.bootstrap audit rows = %d, want 1", n)
	}
}

func TestBootstrapIsNoOpOnceAUserExists(t *testing.T) {
	pool := freshDB(t)
	ctx := context.Background()

	if created, err := BootstrapAdmin(ctx, pool, "admin", testPassword); err != nil || !created {
		t.Fatalf("first BootstrapAdmin() = %v, %v; want true, nil", created, err)
	}
	created, err := BootstrapAdmin(ctx, pool, "second", testPassword)
	if err != nil || created {
		t.Errorf("second BootstrapAdmin() = %v, %v; want false, nil", created, err)
	}
	if n := countRows(t, pool, "users"); n != 1 {
		t.Errorf("users after second run = %d, want 1", n)
	}
}

// Changing ADMIN_PASSWORD after the first run must not change the stored admin.
func TestBootstrapIgnoresChangedPasswordAfterFirstRun(t *testing.T) {
	pool := freshDB(t)
	ctx := context.Background()
	const changed = "a different password 123"

	if _, err := BootstrapAdmin(ctx, pool, "admin", testPassword); err != nil {
		t.Fatalf("first BootstrapAdmin() = %v", err)
	}
	if _, err := BootstrapAdmin(ctx, pool, "admin", changed); err != nil {
		t.Fatalf("second BootstrapAdmin() = %v", err)
	}
	hash := storedHash(t, pool, "admin")
	if ok, _ := VerifyPassword(testPassword, hash); !ok {
		t.Error("the original bootstrap password no longer verifies")
	}
	if ok, _ := VerifyPassword(changed, hash); ok {
		t.Error("the changed ADMIN_PASSWORD was applied; it must be ignored")
	}
}

func TestBootstrapRefusesWeakPasswordWithoutWritingRow(t *testing.T) {
	pool := freshDB(t)

	created, err := BootstrapAdmin(context.Background(), pool, "admin", "short")
	if !errors.Is(err, ErrPasswordPolicy) {
		t.Errorf("BootstrapAdmin(short) error = %v, want ErrPasswordPolicy", err)
	}
	if created {
		t.Error("BootstrapAdmin(short) reported created")
	}
	if n := countRows(t, pool, "users"); n != 0 {
		t.Errorf("users after refused bootstrap = %d, want 0", n)
	}
}

// Several instances starting at once must create exactly one admin.
func TestBootstrapCreatesExactlyOneAdminUnderConcurrentStarts(t *testing.T) {
	pool := freshDB(t)
	ctx := context.Background()
	const starts = 8

	var wg sync.WaitGroup
	var createdCount atomic.Int32
	for i := range starts {
		wg.Add(1)
		go func() {
			defer wg.Done()
			created, err := BootstrapAdmin(ctx, pool, fmt.Sprintf("admin-%d", i), testPassword)
			if err != nil {
				t.Errorf("concurrent BootstrapAdmin() = %v", err)
				return
			}
			if created {
				createdCount.Add(1)
			}
		}()
	}
	wg.Wait()

	if n := createdCount.Load(); n != 1 {
		t.Errorf("creations = %d, want exactly 1", n)
	}
	if n := countRows(t, pool, "users"); n != 1 {
		t.Errorf("users = %d, want exactly 1", n)
	}
}

func TestBootstrapRefusesInvalidUsernameWithoutWritingRow(t *testing.T) {
	for _, name := range []string{"", "ab", strings.Repeat("a", 65)} {
		t.Run(fmt.Sprintf("len=%d", len(name)), func(t *testing.T) {
			pool := freshDB(t)

			created, err := BootstrapAdmin(context.Background(), pool, name, testPassword)
			if !errors.Is(err, ErrInvalidUsername) || created {
				t.Errorf("BootstrapAdmin(username of %d characters) = %v, %v; want ErrInvalidUsername", len([]rune(name)), created, err)
			}
			if n := countRows(t, pool, "users"); n != 0 {
				t.Errorf("users = %d, want 0", n)
			}
		})
	}
}

// The username is data, never SQL: a hostile name is stored verbatim.
func TestBootstrapTreatsUsernameAsDataNotSQL(t *testing.T) {
	pool := freshDB(t)
	const hostile = "admin'; DROP TABLE users; --"

	if created, err := BootstrapAdmin(context.Background(), pool, hostile, testPassword); err != nil || !created {
		t.Fatalf("BootstrapAdmin(hostile) = %v, %v; want true, nil", created, err)
	}
	var stored string
	if err := pool.QueryRow(context.Background(), `SELECT username FROM users`).Scan(&stored); err != nil {
		t.Fatalf("reading username: %v", err)
	}
	if stored != hostile {
		t.Errorf("stored username = %q, want it verbatim", stored)
	}
}
