package auth

import (
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// ErrUnknownUser means no account has the given id.
var ErrUnknownUser = errors.New("auth: no such user")

// ErrPasswordUnchanged means the new password is the current one.
var ErrPasswordUnchanged = errors.New("the new password must differ from the current one")

// UserByID loads the account state that a session check needs.
func UserByID(ctx context.Context, pool *pgxpool.Pool, id string) (User, error) {
	var u User
	err := pool.QueryRow(ctx,
		`SELECT id::text, username, must_change_password, session_version FROM users WHERE id = $1::uuid`, id,
	).Scan(&u.ID, &u.Username, &u.MustChangePassword, &u.SessionVersion)
	if errors.Is(err, pgx.ErrNoRows) {
		return User{}, ErrUnknownUser
	}
	if err != nil {
		return User{}, fmt.Errorf("auth: loading user: %w", err)
	}
	return u, nil
}

// ChangePassword replaces the password after checking the current one. A wrong
// current password counts toward the same throttles as sign-in. It clears
// must_change_password and bumps session_version, so every other session stops
// working. It returns the new session version.
func ChangePassword(ctx context.Context, pool *pgxpool.Pool, userID, current, next, sourceIP string) (int, error) {
	var username, hash string
	err := pool.QueryRow(ctx,
		`SELECT username, password_hash FROM users WHERE id = $1::uuid`, userID,
	).Scan(&username, &hash)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, ErrUnknownUser
	}
	if err != nil {
		return 0, fmt.Errorf("auth: change password lookup: %w", err)
	}

	// Counted before the slot is taken, as in Authenticate.
	if err := admitAddress(ctx, pool, username, sourceIP); err != nil {
		return 0, err
	}
	if !tryAcquire(verifySlots) {
		return 0, ErrBusy
	}
	defer releaseSlot(verifySlots)
	key := accountSubject(username, sourceIP)
	accepted, lockedNow, err := reserve(ctx, pool, "account_ip", key, maxFailedLogins)
	if err != nil {
		return 0, err
	}
	if !accepted {
		_, _ = VerifyPassword(current, hash)
		return 0, failLogin(ctx, pool, username, "auth.password.change", sourceIP)
	}

	ok, err := VerifyPassword(current, hash)
	if err != nil {
		return 0, fmt.Errorf("auth: verifying current password: %w", err)
	}
	if lockedNow {
		if err := Audit(ctx, pool, username, "auth.lockout", "failure", sourceIP); err != nil {
			return 0, err
		}
	}
	if lockedNow || !ok {
		return 0, failLogin(ctx, pool, username, "auth.password.change", sourceIP)
	}

	// The current password was right, so this address's count starts again.
	cleared, err := clearThrottle(ctx, pool, key)
	if err != nil {
		return 0, err
	}
	if !cleared {
		return 0, failLogin(ctx, pool, username, "auth.password.change", sourceIP)
	}

	if err := forgiveAddress(ctx, pool, addressSubject(sourceIP)); err != nil {
		return 0, err
	}
	if err := ValidatePassword(next); err != nil {
		return 0, err
	}
	same, err := VerifyPassword(next, hash)
	if err != nil {
		return 0, fmt.Errorf("auth: comparing new password: %w", err)
	}
	if same {
		return 0, ErrPasswordUnchanged
	}
	newHash, err := HashPassword(next)
	if err != nil {
		return 0, err
	}
	var version int
	err = pool.QueryRow(ctx,
		`UPDATE users SET password_hash = $2, must_change_password = false,
		        session_version = session_version + 1, updated_at = now()
		  WHERE id = $1::uuid
		  RETURNING session_version`, userID, newHash,
	).Scan(&version)
	if err != nil {
		return 0, fmt.Errorf("auth: storing new password: %w", err)
	}
	if err := Audit(ctx, pool, username, "auth.password.change", "success", sourceIP); err != nil {
		return 0, err
	}
	return version, nil
}
