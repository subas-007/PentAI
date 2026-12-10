// Package store owns the database schema and its migrations.
package store

import (
	"embed"
	"errors"
	"net/url"

	"github.com/golang-migrate/migrate/v4"
	// Registers the pgx5 database driver used by newMigrator.
	_ "github.com/golang-migrate/migrate/v4/database/pgx/v5"
	"github.com/golang-migrate/migrate/v4/source/iofs"
)

//go:embed migrations/*.sql
var migrationFS embed.FS

// Up applies every pending migration. Having nothing to apply is not an error.
func Up(databaseURL string) error {
	m, err := newMigrator(databaseURL)
	if err != nil {
		return err
	}
	err = m.Up()
	if errors.Is(err, migrate.ErrNoChange) {
		err = nil
	}
	srcErr, dbErr := m.Close()
	return errors.Join(err, srcErr, dbErr)
}

// newMigrator reads the embedded migrations and connects to the database.
// Driver errors can echo the URL and its password (pgx redacts only on a best
// effort basis), so the cause is dropped and a generic error returned. To see
// the real cause, run psql with the same URL.
func newMigrator(databaseURL string) (*migrate.Migrate, error) {
	src, err := iofs.New(migrationFS, "migrations")
	if err != nil {
		return nil, err
	}
	u, err := url.Parse(databaseURL)
	if err != nil || (u.Scheme != "postgres" && u.Scheme != "postgresql") {
		return nil, errors.New("store: DATABASE_URL must be a postgres:// URL")
	}
	// The migrate pgx/v5 driver is registered under the pgx5 scheme.
	u.Scheme = "pgx5"
	m, err := migrate.NewWithSourceInstance("iofs", src, u.String())
	if err != nil {
		return nil, errors.New("store: cannot open the migrations for the database")
	}
	return m, nil
}
