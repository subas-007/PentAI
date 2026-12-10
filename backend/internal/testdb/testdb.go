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
