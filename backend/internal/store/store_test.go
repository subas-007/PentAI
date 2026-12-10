package store

import (
	"context"
	"errors"
	"io/fs"
	"strings"
	"testing"

	"github.com/golang-migrate/migrate/v4"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"pentagi/backend/internal/testdb"
)

// resetDB drops everything and migrates up, so each test starts clean.
func resetDB(t *testing.T, databaseURL string) {
	t.Helper()
	m, err := newMigrator(databaseURL)
	if err != nil {
		t.Fatalf("newMigrator() = %v", err)
	}
	defer func() { _, _ = m.Close() }()
	if err := m.Down(); err != nil && !errors.Is(err, migrate.ErrNoChange) {
		t.Fatalf("Down() = %v", err)
	}
	if err := Up(databaseURL); err != nil {
		t.Fatalf("Up() = %v", err)
	}
}

// sqlState returns the SQLSTATE code of a Postgres error, or "" for other errors.
func sqlState(err error) string {
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		return pgErr.Code
	}
	return ""
}

func TestMigrationsShipAsUpDownPairs(t *testing.T) {
	for _, name := range []string{"0001_init.up.sql", "0001_init.down.sql"} {
		if _, err := fs.Stat(migrationFS, "migrations/"+name); err != nil {
			t.Errorf("embedded migration %s missing: %v", name, err)
		}
	}
}

func TestUpCreatesSchemaDownRemovesItUpAgain(t *testing.T) {
	databaseURL := testdb.URL(t)
	resetDB(t, databaseURL)
	pool := testdb.Pool(t, databaseURL)
	ctx := context.Background()

	requireTables(ctx, t, pool, true)

	m, err := newMigrator(databaseURL)
	if err != nil {
		t.Fatalf("newMigrator() = %v", err)
	}
	if err := m.Down(); err != nil {
		t.Fatalf("Down() = %v", err)
	}
	_, _ = m.Close()
	requireTables(ctx, t, pool, false)

	if err := Up(databaseURL); err != nil {
		t.Fatalf("second Up() = %v", err)
	}
	requireTables(ctx, t, pool, true)
}

func requireTables(ctx context.Context, t *testing.T, pool *pgxpool.Pool, want bool) {
	t.Helper()
	for _, table := range []string{"users", "sessions", "audit_events"} {
		var exists bool
		if err := pool.QueryRow(ctx, `SELECT to_regclass($1) IS NOT NULL`, "public."+table).Scan(&exists); err != nil {
			t.Fatalf("checking table %s: %v", table, err)
		}
		if exists != want {
			t.Errorf("table %s exists = %v, want %v", table, exists, want)
		}
	}
}

func TestUsernameIsUniqueIgnoringCase(t *testing.T) {
	databaseURL := testdb.URL(t)
	resetDB(t, databaseURL)
	pool := testdb.Pool(t, databaseURL)
	ctx := context.Background()

	insert := `INSERT INTO users (username, password_hash) VALUES ($1, 'hash')`
	if _, err := pool.Exec(ctx, insert, "Admin"); err != nil {
		t.Fatalf("first insert = %v", err)
	}
	_, err := pool.Exec(ctx, insert, "admin")
	if sqlState(err) != "23505" {
		t.Errorf("duplicate username differing by case: SQLSTATE %q, want 23505 (unique_violation); err = %v", sqlState(err), err)
	}
}

func TestUsernameLengthIsBounded(t *testing.T) {
	databaseURL := testdb.URL(t)
	resetDB(t, databaseURL)
	pool := testdb.Pool(t, databaseURL)
	ctx := context.Background()

	insert := `INSERT INTO users (username, password_hash) VALUES ($1, 'hash')`
	for _, name := range []string{"ab", strings.Repeat("a", 65)} {
		_, err := pool.Exec(ctx, insert, name)
		if sqlState(err) != "23514" {
			t.Errorf("username of length %d: SQLSTATE %q, want 23514 (check_violation); err = %v", len(name), sqlState(err), err)
		}
	}
}

func TestNewUsersMustChangePasswordByDefault(t *testing.T) {
	databaseURL := testdb.URL(t)
	resetDB(t, databaseURL)
	pool := testdb.Pool(t, databaseURL)
	ctx := context.Background()

	if _, err := pool.Exec(ctx, `INSERT INTO users (username, password_hash) VALUES ('admin', 'hash')`); err != nil {
		t.Fatalf("insert = %v", err)
	}
	var mustChange bool
	if err := pool.QueryRow(ctx, `SELECT must_change_password FROM users WHERE username = 'admin'`).Scan(&mustChange); err != nil {
		t.Fatalf("select = %v", err)
	}
	if !mustChange {
		t.Error("must_change_password = false, want true for a new user")
	}
}

func TestAuditOutcomeIsRestrictedToSuccessOrFailure(t *testing.T) {
	databaseURL := testdb.URL(t)
	resetDB(t, databaseURL)
	pool := testdb.Pool(t, databaseURL)
	ctx := context.Background()

	_, err := pool.Exec(ctx, `INSERT INTO audit_events (actor, action, outcome) VALUES ('admin', 'auth.login', 'maybe')`)
	if sqlState(err) != "23514" {
		t.Errorf("invalid outcome: SQLSTATE %q, want 23514 (check_violation); err = %v", sqlState(err), err)
	}
}
