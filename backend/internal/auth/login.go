package auth

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

// ErrInvalidCredentials is returned for an unknown user, a wrong password and
// a locked account alike, so the response reveals nothing about accounts.
var ErrInvalidCredentials = errors.New("invalid username or password")

// ErrBusy means the server is at a limit, so this attempt was refused before it
// touched the account. It is never counted against the account. A refusal for
// want of a password-check slot still counts against its source address. A
// refusal at the database gate does not, because it never reached the database.
var ErrBusy = errors.New("auth: too many sign-in checks in progress, try again shortly")

// User is an account that passed authentication.
type User struct {
	ID                 string
	Username           string
	MustChangePassword bool
	SessionVersion     int
}

const (
	// maxFailedLogins locks one account from one address after this many attempts.
	maxFailedLogins = 5
	// maxAttemptsFromIP caps one address across all accounts, so a guessing run
	// over many usernames from one address stops.
	maxAttemptsFromIP = 50
	lockoutMinutes    = 15
	// maxAuditActor matches the username limit, so an overlong attempt is cut
	// before it reaches the audit insert.
	maxAuditActor = 64
	// maxConcurrentVerifies bounds memory: each Argon2 check allocates 64 MiB.
	maxConcurrentVerifies = 4
	// maxAddressChecks bounds the sign-in requests that query the throttle table at
	// once. Beyond it a request is refused before any query, so a flood cannot fill
	// the connection pool, and the refused request is not counted.
	maxAddressChecks = 2
	// addressWindowMinutes is how long an address's failure count runs before it starts afresh.
	addressWindowMinutes = 15
)

// verifySlots holds one token per password check that is running.
var verifySlots = make(chan struct{}, maxConcurrentVerifies)

// addressSlots holds one token per sign-in request that is querying the throttle table.
var addressSlots = make(chan struct{}, maxAddressChecks)

// tryAcquire takes a slot from sem without waiting. It reports false when all are taken.
func tryAcquire(sem chan struct{}) bool {
	select {
	case sem <- struct{}{}:
		return true
	default:
		return false
	}
}

func releaseSlot(sem chan struct{}) {
	<-sem
}

// dummyHash is a real Argon2id hash of a random secret that nobody knows.
// Unknown users are verified against it, so they take as long as real accounts.
const dummyHash = "$argon2id$v=19$m=65536,t=3,p=2$qO/LNCgR7eGyb9pNZ04QLw$O1BI7l0tgu2yX9f9cW5qipFssKv+bYsjPcPyXKpX0c8"

// checkPassword is a variable so tests can observe the verify calls.
var checkPassword = VerifyPassword

// Authenticate checks a username and password. sourceIP is an address literal,
// or "" when unknown; it is stored in the audit trail and keys the throttles.
func Authenticate(ctx context.Context, pool *pgxpool.Pool, username, password, sourceIP string) (User, error) {
	actor := auditActor(username)
	// The address is counted before a verify slot is taken, so a flood of refused
	// checks counts against that address instead of holding the slots for free.
	if err := admitAddress(ctx, pool, actor, sourceIP); err != nil {
		return User{}, err
	}
	if !tryAcquire(verifySlots) {
		return User{}, ErrBusy
	}
	defer releaseSlot(verifySlots)

	var u User
	var hash string
	err := pool.QueryRow(ctx,
		`SELECT id::text, username, password_hash, must_change_password, session_version
		   FROM users WHERE lower(username) = lower($1)`, username,
	).Scan(&u.ID, &u.Username, &hash, &u.MustChangePassword, &u.SessionVersion)
	if errors.Is(err, pgx.ErrNoRows) {
		// Same work as a real check, so timing does not reveal the account.
		_, _ = checkPassword(password, dummyHash)
		return User{}, failLogin(ctx, pool, actor, "auth.login", sourceIP)
	}
	if err != nil {
		return User{}, fmt.Errorf("auth: login lookup: %w", err)
	}

	key := accountSubject(u.Username, sourceIP)
	accepted, lockedNow, err := reserve(ctx, pool, "account_ip", key, maxFailedLogins)
	if err != nil {
		return User{}, err
	}
	if !accepted {
		_, _ = checkPassword(password, hash)
		return User{}, failLogin(ctx, pool, actor, "auth.login.locked", sourceIP)
	}

	ok, err := checkPassword(password, hash)
	if err != nil {
		return User{}, fmt.Errorf("auth: verifying password: %w", err)
	}
	if lockedNow {
		// This attempt set the lock, so it is refused even if the password was right.
		if err := Audit(ctx, pool, actor, "auth.lockout", "failure", sourceIP); err != nil {
			return User{}, err
		}
	}
	if lockedNow || !ok {
		return User{}, failLogin(ctx, pool, actor, "auth.login", sourceIP)
	}

	cleared, err := clearThrottle(ctx, pool, key)
	if err != nil {
		return User{}, err
	}
	if !cleared {
		// A concurrent attempt from this address locked the account while this correct password was checked.
		return User{}, failLogin(ctx, pool, actor, "auth.login.locked", sourceIP)
	}
	if err := forgiveAddress(ctx, pool, addressSubject(sourceIP)); err != nil {
		return User{}, err
	}
	if err := Audit(ctx, pool, actor, "auth.login", "success", sourceIP); err != nil {
		return User{}, err
	}
	return u, nil
}

// admitAddress counts one attempt against its source address, across all
// accounts, and refuses it once the address is over its cap.
func admitAddress(ctx context.Context, pool *pgxpool.Pool, actor, sourceIP string) error {
	if !tryAcquire(addressSlots) {
		return ErrBusy
	}
	defer releaseSlot(addressSlots)
	subject := addressSubject(sourceIP)
	if err := restartWindow(ctx, pool, subject); err != nil {
		return err
	}
	accepted, lockedNow, err := reserve(ctx, pool, "ip", subject, maxAttemptsFromIP)
	if err != nil {
		return err
	}
	if accepted && !lockedNow {
		return nil
	}
	return failLogin(ctx, pool, actor, "auth.throttle", sourceIP)
}

// reserve counts one attempt against a throttle, in one atomic statement that
// refuses a subject already locked. Parallel requests therefore cannot each take
// a guess before the lock lands. It reports whether the attempt was accepted and
// whether this attempt set the lock.
func reserve(ctx context.Context, pool *pgxpool.Pool, scope, subject string, limit int) (accepted, lockedNow bool, err error) {
	err = pool.QueryRow(ctx,
		`INSERT INTO login_throttles (scope, subject, failed) VALUES ($1, $2, 1)
		 ON CONFLICT (scope, subject) DO UPDATE SET
		   failed       = CASE WHEN login_throttles.failed + 1 >= $3 THEN 0 ELSE login_throttles.failed + 1 END,
		   locked_until = CASE WHEN login_throttles.failed + 1 >= $3 THEN now() + make_interval(mins => $4) ELSE login_throttles.locked_until END,
		   updated_at   = now()
		 WHERE login_throttles.locked_until IS NULL OR login_throttles.locked_until <= now()
		 RETURNING COALESCE(login_throttles.locked_until > now(), false)`,
		scope, subject, limit, lockoutMinutes,
	).Scan(&lockedNow)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, false, nil
	}
	if err != nil {
		return false, false, fmt.Errorf("auth: reserving an attempt: %w", err)
	}
	return true, lockedNow, nil
}

// restartWindow starts a new count for an address whose window has passed. A lock
// in force is left as it is.
func restartWindow(ctx context.Context, pool *pgxpool.Pool, subject string) error {
	if _, err := pool.Exec(ctx,
		`UPDATE login_throttles SET failed = 0, window_started_at = now()
		  WHERE scope = 'ip' AND subject = $1
		    AND window_started_at <= now() - make_interval(mins => $2)
		    AND (locked_until IS NULL OR locked_until <= now())`,
		subject, addressWindowMinutes); err != nil {
		return fmt.Errorf("auth: restarting the address window: %w", err)
	}
	return nil
}

// forgiveAddress takes back the attempt that a correct password just counted, so
// an address counts failures only.
func forgiveAddress(ctx context.Context, pool *pgxpool.Pool, subject string) error {
	if _, err := pool.Exec(ctx,
		`UPDATE login_throttles SET failed = GREATEST(failed - 1, 0) WHERE scope = 'ip' AND subject = $1`,
		subject); err != nil {
		return fmt.Errorf("auth: giving back an address attempt: %w", err)
	}
	return nil
}

// clearThrottle resets one account-and-address count after a correct password.
// It clears nothing if the subject is locked by a concurrent attempt, and it
// reports whether it did clear.
func clearThrottle(ctx context.Context, pool *pgxpool.Pool, subject string) (bool, error) {
	tag, err := pool.Exec(ctx,
		`UPDATE login_throttles SET failed = 0, locked_until = NULL, updated_at = now()
		 WHERE scope = 'account_ip' AND subject = $1 AND (locked_until IS NULL OR locked_until <= now())`, subject)
	if err != nil {
		return false, fmt.Errorf("auth: clearing failures: %w", err)
	}
	return tag.RowsAffected() == 1, nil
}

// BreakGlassUnlock clears every sign-in throttle. It is the operator's way back
// in when a lock is in the way. The clear and its audit row commit together, so
// an unlock that cannot be audited does not happen.
func BreakGlassUnlock(ctx context.Context, pool *pgxpool.Pool, operator string) (int64, error) {
	tx, err := pool.Begin(ctx)
	if err != nil {
		return 0, fmt.Errorf("auth: starting unlock: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }() // a no-op once committed
	tag, err := tx.Exec(ctx, `DELETE FROM login_throttles`)
	if err != nil {
		return 0, fmt.Errorf("auth: clearing throttles: %w", err)
	}
	if err := Audit(ctx, tx, operator, "auth.throttle.cleared", "success", ""); err != nil {
		return 0, err
	}
	if err := tx.Commit(ctx); err != nil {
		return 0, fmt.Errorf("auth: committing unlock: %w", err)
	}
	return tag.RowsAffected(), nil
}

// addressSubject is the throttle key for a source address. An IPv6 address keys on
// its /64, since one site usually owns the whole prefix, so changing the low bits
// does not buy a new bucket. An unknown address shares one bucket.
func addressSubject(sourceIP string) string {
	if sourceIP == "" {
		return "unknown"
	}
	addr, err := netip.ParseAddr(sourceIP)
	if err != nil {
		return sourceIP
	}
	addr = addr.Unmap()
	if addr.Is6() {
		return netip.PrefixFrom(addr, 64).Masked().String()
	}
	return addr.String()
}

// accountSubject is the throttle key for one account, from one address.
func accountSubject(username, sourceIP string) string {
	return strings.ToLower(username) + "|" + addressSubject(sourceIP)
}

// failLogin audits a refused attempt and returns ErrInvalidCredentials. If the
// audit record cannot be written, that error is returned instead, so a refusal
// is never silent.
func failLogin(ctx context.Context, pool *pgxpool.Pool, actor, action, sourceIP string) error {
	if err := Audit(ctx, pool, actor, action, "failure", sourceIP); err != nil {
		return err
	}
	return ErrInvalidCredentials
}

// execer is what Audit needs: the pool, or a transaction the audited change commits with.
type execer interface {
	Exec(ctx context.Context, sql string, arguments ...any) (pgconn.CommandTag, error)
}

// Audit writes one security event. An empty sourceIP is stored as NULL.
func Audit(ctx context.Context, db execer, actor, action, outcome, sourceIP string) error {
	if _, err := db.Exec(ctx,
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
