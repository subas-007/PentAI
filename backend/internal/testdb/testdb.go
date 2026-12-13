// Package testdb is the one place that decides whether an integration test may
// use a database. Several packages share it, so the safety rail has one copy.
// Packages share one database and reset it, so run go test with -p 1; running
// them in parallel makes one package's migrations collide with another's.
package testdb

import (
	"context"
	"errors"
	"net/url"
	"os"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"
)

// URL returns TEST_DATABASE_URL, or skips locally when it is unset. In CI an
// unset variable fails the test instead, so CI cannot pass without a database.
func URL(t testing.TB) string {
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

// Pool returns a pool on databaseURL, closed when the test ends.
func Pool(t testing.TB, databaseURL string) *pgxpool.Pool {
	t.Helper()
	pool, err := pgxpool.New(context.Background(), databaseURL)
	if err != nil {
		t.Fatalf("pgxpool.New() = %v", err)
	}
	t.Cleanup(pool.Close)
	return pool
}

// Fresh migrates the database with up, empties the tables the tests use, and
// returns a pool. up is a parameter because store's own tests import testdb,
// so testdb cannot import store.
func Fresh(t testing.TB, up func(databaseURL string) error) *pgxpool.Pool {
	t.Helper()
	databaseURL := URL(t)
	if err := up(databaseURL); err != nil {
		t.Fatalf("migrating the test database: %v", err)
	}
	pool := Pool(t, databaseURL)
	// One statement, so the foreign keys between these tables do not block the truncate.
	if _, err := pool.Exec(context.Background(),
		`TRUNCATE users, sessions, audit_events, login_throttles, flows, subtasks, flow_events, approvals`); err != nil {
		t.Fatalf("truncating the test database: %v", err)
	}
	return pool
}

// requireTestDatabase refuses any database whose name does not end in _test.
// Integration tests drop tables, so a production URL must never pass.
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
