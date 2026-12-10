package auth

import (
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// ErrInvalidCredentials is returned for an unknown user, a wrong password and
// a locked account alike, so the response reveals nothing about accounts.
var ErrInvalidCredentials = errors.New("invalid username or password")

// User is an account that passed authentication.
type User struct {
	ID                 string
	Username           string
	MustChangePassword bool
	SessionVersion     int
}

const (
	maxFailedLogins = 5
	lockoutMinutes  = 15
	// maxAuditActor matches the username limit, so an overlong attempt is cut
	// before it reaches the audit insert.
	maxAuditActor = 64
)

// dummyHash is a real Argon2id hash of a random secret that nobody knows.
// Unknown users are verified against it, so they take as long as real accounts.
const dummyHash = "$argon2id$v=19$m=65536,t=3,p=2$qO/LNCgR7eGyb9pNZ04QLw$O1BI7l0tgu2yX9f9cW5qipFssKv+bYsjPcPyXKpX0c8"

// checkPassword is a variable so tests can observe the verify calls.
var checkPassword = VerifyPassword

// Authenticate checks a username and password. sourceIP is an address literal,
// or "" when unknown; it is stored in the audit trail.
func Authenticate(ctx context.Context, pool *pgxpool.Pool, username, password, sourceIP string) (User, error) {
	actor := auditActor(username)
	var u User
	var hash string
	var locked bool
	err := pool.QueryRow(ctx,
		`SELECT id::text, username, password_hash, must_change_password, session_version,
		        COALESCE(locked_until > now(), false)
		   FROM users WHERE lower(username) = lower($1)`, username,
	).Scan(&u.ID, &u.Username, &hash, &u.MustChangePassword, &u.SessionVersion, &locked)

	if errors.Is(err, pgx.ErrNoRows) {
		// Same work as a real check, so timing does not reveal the account.
		_, _ = checkPassword(password, dummyHash)
		return User{}, failLogin(ctx, pool, actor, "auth.login", sourceIP)
	}
	if err != nil {
		return User{}, fmt.Errorf("auth: login lookup: %w", err)
	}

	if locked {
		_, _ = checkPassword(password, hash)
		return User{}, failLogin(ctx, pool, actor, "auth.login.locked", sourceIP)
	}

	ok, err := checkPassword(password, hash)
	if err != nil {
		return User{}, fmt.Errorf("auth: verifying password: %w", err)
	}
	if !ok {
		justLocked, err := recordFailure(ctx, pool, u.ID)
		if err != nil {
			return User{}, err
		}
		if justLocked {
			if err := audit(ctx, pool, actor, "auth.lockout", "failure", sourceIP); err != nil {
				return User{}, err
			}
		}
		return User{}, failLogin(ctx, pool, actor, "auth.login", sourceIP)
	}

	if _, err := pool.Exec(ctx,
		`UPDATE users SET failed_logins = 0, locked_until = NULL WHERE id = $1::uuid`, u.ID); err != nil {
		return User{}, fmt.Errorf("auth: clearing failures: %w", err)
	}
	if err := audit(ctx, pool, actor, "auth.login", "success", sourceIP); err != nil {
		return User{}, err
	}
	return u, nil
}

// recordFailure counts one failed attempt in a single statement, so concurrent
// failures cannot lose a count. It reports whether this failure set the lock.
func recordFailure(ctx context.Context, pool *pgxpool.Pool, userID string) (bool, error) {
	var locked bool
	err := pool.QueryRow(ctx,
		`UPDATE users SET
		   failed_logins = CASE WHEN failed_logins + 1 >= $2 THEN 0 ELSE failed_logins + 1 END,
		   locked_until  = CASE WHEN failed_logins + 1 >= $2 THEN now() + make_interval(mins => $3) ELSE locked_until END,
		   updated_at    = now()
		 WHERE id = $1::uuid
		 RETURNING COALESCE(locked_until > now(), false)`,
		userID, maxFailedLogins, lockoutMinutes,
	).Scan(&locked)
	if err != nil {
		return false, fmt.Errorf("auth: recording failed login: %w", err)
	}
	return locked, nil
}

// failLogin audits a refused attempt and returns ErrInvalidCredentials. If the
// audit record cannot be written, that error is returned instead, so a refusal
// is never silent.
func failLogin(ctx context.Context, pool *pgxpool.Pool, actor, action, sourceIP string) error {
	if err := audit(ctx, pool, actor, action, "failure", sourceIP); err != nil {
		return err
	}
	return ErrInvalidCredentials
}

// audit writes one security event. An empty sourceIP is stored as NULL.
func audit(ctx context.Context, pool *pgxpool.Pool, actor, action, outcome, sourceIP string) error {
	if _, err := pool.Exec(ctx,
		`INSERT INTO audit_events (actor, action, outcome, source_ip) VALUES ($1, $2, $3, NULLIF($4, '')::inet)`,
		actor, action, outcome, sourceIP); err != nil {
		return fmt.Errorf("auth: writing audit event: %w", err)
	}
	return nil
}

func auditActor(username string) string {
	r := []rune(username)
	if len(r) > maxAuditActor {
		r = r[:maxAuditActor]
	}
	return string(r)
}
