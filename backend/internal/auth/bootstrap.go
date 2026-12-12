package auth

import (
	"context"
	"errors"
	"fmt"
	"unicode/utf8"

	"github.com/jackc/pgx/v5/pgxpool"
)

// ErrInvalidUsername marks a username outside the 3 to 64 character range.
var ErrInvalidUsername = errors.New("username must be 3 to 64 characters")

// bootstrapLockKey is the advisory lock that serialises first-run bootstrap
// across instances. The value is arbitrary but fixed, and is only used here.
const bootstrapLockKey int64 = 7261001

// BootstrapAdmin creates the first admin when the users table is empty. Once
// any user exists it returns false and changes nothing, so the password from
// the environment is read only on the first run.
func BootstrapAdmin(ctx context.Context, pool *pgxpool.Pool, username, password string) (bool, error) {
	if n := utf8.RuneCountInString(username); n < 3 || n > 64 {
		return false, ErrInvalidUsername
	}
	tx, err := pool.Begin(ctx)
	if err != nil {
		return false, fmt.Errorf("auth: bootstrap: begin: %w", err)
	}
	// Rolling back after a successful commit returns an error we do not need.
	defer func() { _ = tx.Rollback(ctx) }()

	// The lock makes the count and the insert one step, so concurrent starts
	// cannot both see an empty table.
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, bootstrapLockKey); err != nil {
		return false, fmt.Errorf("auth: bootstrap: lock: %w", err)
	}
	var users int
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM users`).Scan(&users); err != nil {
		return false, fmt.Errorf("auth: bootstrap: count users: %w", err)
	}
	if users > 0 {
		return false, nil
	}

	hash, err := HashPassword(password)
	if err != nil {
		return false, err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO users (username, password_hash) VALUES ($1, $2)`, username, hash); err != nil {
		return false, fmt.Errorf("auth: bootstrap: insert admin: %w", err)
	}
	if _, err := tx.Exec(ctx,
		`INSERT INTO audit_events (actor, action, outcome) VALUES ($1, 'auth.bootstrap', 'success')`, username); err != nil {
		return false, fmt.Errorf("auth: bootstrap: audit: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return false, fmt.Errorf("auth: bootstrap: commit: %w", err)
	}
	return true, nil
}
