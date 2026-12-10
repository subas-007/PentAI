package store

import (
	"context"
	"errors"
	"io/fs"
	"net/url"
	"os"
	"strings"
	"testing"

	"github.com/golang-migrate/migrate/v4"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

// requireTestDatabase refuses any database whose name does not end in _test.
// The integration tests drop tables, so a production URL must never pass.
func requireTestDatabase(databaseURL string) error {
	u, err := url.Parse(databaseURL)
	if err != nil {
		return errors.New("TEST_DATABASE_URL is not a valid URL")
	}
	name := strings.TrimPrefix(u.Path, "/")
	if name == "_test" || !strings.HasSuffix(name, "_test") {
		return errors.New("TEST_DATABASE_URL must name a database ending in _test; refusing to drop tables in another database")
	}
	return nil
}

// integrationDB returns TEST_DATABASE_URL, or skips locally when it is unset.
// In CI an unset variable fails the build instead of skipping silently.
func integrationDB(t *testing.T) string {
	t.Helper()
	databaseURL := os.Getenv("TEST_DATABASE_URL")
	if databaseURL == "" {
		if os.Getenv("CI") != "" {
			t.Fatal("TEST_DATABASE_URL must be set in CI")
		}
		t.Skip("set TEST_DATABASE_URL to a disposable *_test database to run")
	}
	if err := requireTestDatabase(databaseURL); err != nil {
		t.Fatal(err)
	}
	return databaseURL
}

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

func openPool(t *testing.T, databaseURL string) *pgxpool.Pool {
	t.Helper()
	pool, err := pgxpool.New(context.Background(), databaseURL)
	if err != nil {
		t.Fatalf("pgxpool.New() = %v", err)
	}
	t.Cleanup(pool.Close)
	return pool
}

// sqlState returns the SQLSTATE code of a Postgres error, or "" for other errors.
func sqlState(err error) string {
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		return pgErr.Code
	}
	return ""
}

func TestRequireTestDatabaseAcceptsOnlyTestNamedDatabases(t *testing.T) {
	cases := []struct {
		name string
		url  string
		ok   bool
	}{
		{"test database", "postgres://postgres@127.0.0.1:15432/pentagi_test?sslmode=disable", true},
		{"production name", "postgres://postgres@127.0.0.1:15432/pentagi?sslmode=disable", false},
		{"no database name", "postgres://postgres@127.0.0.1:15432/", false},
		{"not a url", "not a url", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := requireTestDatabase(tc.url)
			if tc.ok && err != nil {
				t.Errorf("requireTestDatabase() = %v, want nil", err)
			}
			if !tc.ok && err == nil {
				t.Error("requireTestDatabase() = nil, want an error")
			}
		})
	}
}

func TestMigrationsShipAsUpDownPairs(t *testing.T) {
	for _, name := range []string{"0001_init.up.sql", "0001_init.down.sql"} {
		if _, err := fs.Stat(migrationFS, "migrations/"+name); err != nil {
			t.Errorf("embedded migration %s missing: %v", name, err)
		}
	}
}

func TestUpCreatesSchemaDownRemovesItUpAgain(t *testing.T) {
	databaseURL := integrationDB(t)
	resetDB(t, databaseURL)
	pool := openPool(t, databaseURL)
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
	databaseURL := integrationDB(t)
	resetDB(t, databaseURL)
	pool := openPool(t, databaseURL)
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
	databaseURL := integrationDB(t)
	resetDB(t, databaseURL)
	pool := openPool(t, databaseURL)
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
	databaseURL := integrationDB(t)
	resetDB(t, databaseURL)
	pool := openPool(t, databaseURL)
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
	databaseURL := integrationDB(t)
	resetDB(t, databaseURL)
	pool := openPool(t, databaseURL)
	ctx := context.Background()

	_, err := pool.Exec(ctx, `INSERT INTO audit_events (actor, action, outcome) VALUES ('admin', 'auth.login', 'maybe')`)
	if sqlState(err) != "23514" {
		t.Errorf("invalid outcome: SQLSTATE %q, want 23514 (check_violation); err = %v", sqlState(err), err)
	}
}
