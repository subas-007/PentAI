package auth

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/alexedwards/argon2id"
	"github.com/jackc/pgx/v5/pgxpool"
)

const loginIP = "203.0.113.7"

// addUser inserts a user directly, so each test controls the stored state.
func addUser(t *testing.T, pool *pgxpool.Pool, username, password string) {
	t.Helper()
	hash, err := HashPassword(password)
	if err != nil {
		t.Fatalf("HashPassword() = %v", err)
	}
	if _, err := pool.Exec(context.Background(),
		`INSERT INTO users (username, password_hash) VALUES ($1, $2)`, username, hash); err != nil {
		t.Fatalf("insert user: %v", err)
	}
}

func failedLogins(t *testing.T, pool *pgxpool.Pool, username string) int {
	t.Helper()
	var n int
	if err := pool.QueryRow(context.Background(),
		`SELECT COALESCE(sum(failed), 0) FROM login_throttles
		  WHERE scope = 'account_ip' AND split_part(subject, '|', 1) = lower($1)`, username).Scan(&n); err != nil {
		t.Fatalf("reading failed count: %v", err)
	}
	return n
}

func auditCount(t *testing.T, pool *pgxpool.Pool, action, outcome string) int {
	t.Helper()
	var n int
	if err := pool.QueryRow(context.Background(),
		`SELECT count(*) FROM audit_events WHERE action = $1 AND outcome = $2`, action, outcome).Scan(&n); err != nil {
		t.Fatalf("counting audit rows: %v", err)
	}
	return n
}

func TestAuthenticateAcceptsCorrectPasswordAndReturnsUser(t *testing.T) {
	pool := freshDB(t)
	addUser(t, pool, "admin", testPassword)

	user, err := Authenticate(context.Background(), pool, "admin", testPassword, loginIP)
	if err != nil {
		t.Fatalf("Authenticate() = %v", err)
	}
	if user.Username != "admin" || user.ID == "" {
		t.Errorf("Authenticate() user = %+v, want Username admin and a non-empty ID", user)
	}
}

func TestAuthenticateMatchesUsernameIgnoringCase(t *testing.T) {
	pool := freshDB(t)
	addUser(t, pool, "admin", testPassword)

	if _, err := Authenticate(context.Background(), pool, "ADMIN", testPassword, loginIP); err != nil {
		t.Errorf("Authenticate(ADMIN) = %v, want the admin account", err)
	}
}

func TestAuthenticateRejectsWrongPassword(t *testing.T) {
	pool := freshDB(t)
	addUser(t, pool, "admin", testPassword)

	_, err := Authenticate(context.Background(), pool, "admin", "wrong password here", loginIP)
	if !errors.Is(err, ErrInvalidCredentials) {
		t.Errorf("wrong password error = %v, want ErrInvalidCredentials", err)
	}
	if n := failedLogins(t, pool, "admin"); n != 1 {
		t.Errorf("failed_logins = %d, want 1", n)
	}
}

// Unknown users and wrong passwords must return the same error, so the
// response does not reveal which usernames exist.
func TestAuthenticateReturnsSameErrorForUnknownUser(t *testing.T) {
	pool := freshDB(t)
	addUser(t, pool, "admin", testPassword)
	ctx := context.Background()

	_, unknownErr := Authenticate(ctx, pool, "nobody", testPassword, loginIP)
	_, wrongErr := Authenticate(ctx, pool, "admin", "wrong password here", loginIP)
	if !errors.Is(unknownErr, ErrInvalidCredentials) || !errors.Is(wrongErr, ErrInvalidCredentials) {
		t.Fatalf("unknown = %v, wrong = %v; want both ErrInvalidCredentials", unknownErr, wrongErr)
	}
	if unknownErr.Error() != wrongErr.Error() {
		t.Errorf("unknown and wrong password errors differ: %q vs %q", unknownErr, wrongErr)
	}
}

func TestAuthenticateDoesNotCreateAccountsForUnknownUsers(t *testing.T) {
	pool := freshDB(t)

	if _, err := Authenticate(context.Background(), pool, "nobody", testPassword, loginIP); !errors.Is(err, ErrInvalidCredentials) {
		t.Errorf("unknown user error = %v, want ErrInvalidCredentials", err)
	}
	if n := countRows(t, pool, "users"); n != 0 {
		t.Errorf("users = %d, want 0", n)
	}
}

// Unknown users must still pay for one Argon2 verify against the dummy hash,
// or response time would reveal which usernames exist.
func TestAuthenticateRunsDummyVerifyForUnknownUser(t *testing.T) {
	pool := freshDB(t)
	var checked []string
	original := checkPassword
	checkPassword = func(password, encoded string) (bool, error) {
		checked = append(checked, encoded)
		return original(password, encoded)
	}
	t.Cleanup(func() { checkPassword = original })

	if _, err := Authenticate(context.Background(), pool, "nobody", testPassword, loginIP); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("unknown user error = %v, want ErrInvalidCredentials", err)
	}
	if len(checked) != 1 || checked[0] != dummyHash {
		t.Errorf("verify calls = %v, want exactly one call against the dummy hash", checked)
	}
}

func TestAuthenticateLocksAccountAfterFiveFailures(t *testing.T) {
	pool := freshDB(t)
	addUser(t, pool, "admin", testPassword)
	ctx := context.Background()

	for i := 1; i <= 5; i++ {
		if _, err := Authenticate(ctx, pool, "admin", "wrong password here", loginIP); !errors.Is(err, ErrInvalidCredentials) {
			t.Fatalf("failure %d error = %v, want ErrInvalidCredentials", i, err)
		}
	}
	if n := auditCount(t, pool, "auth.lockout", "failure"); n != 1 {
		t.Errorf("auth.lockout rows = %d, want 1 after the fifth failure", n)
	}
	// Locked: even the correct password is refused.
	if _, err := Authenticate(ctx, pool, "admin", testPassword, loginIP); !errors.Is(err, ErrInvalidCredentials) {
		t.Errorf("correct password while locked = %v, want ErrInvalidCredentials", err)
	}
	if n := auditCount(t, pool, "auth.login.locked", "failure"); n != 1 {
		t.Errorf("auth.login.locked rows = %d, want 1", n)
	}
}

func TestAuthenticateAcceptsPasswordOnceLockHasExpired(t *testing.T) {
	pool := freshDB(t)
	addUser(t, pool, "admin", testPassword)
	ctx := context.Background()
	for i := 0; i < 5; i++ {
		_, _ = Authenticate(ctx, pool, "admin", "wrong password here", loginIP)
	}
	if _, err := pool.Exec(ctx, `UPDATE login_throttles SET locked_until = now() - interval '1 second'`); err != nil {
		t.Fatalf("expiring the lock: %v", err)
	}

	if _, err := Authenticate(ctx, pool, "admin", testPassword, loginIP); err != nil {
		t.Errorf("correct password after the lock expired = %v, want nil", err)
	}
}

func TestAuthenticateResetsFailureCountOnSuccess(t *testing.T) {
	pool := freshDB(t)
	addUser(t, pool, "admin", testPassword)
	ctx := context.Background()
	for i := 0; i < 3; i++ {
		_, _ = Authenticate(ctx, pool, "admin", "wrong password here", loginIP)
	}

	if _, err := Authenticate(ctx, pool, "admin", testPassword, loginIP); err != nil {
		t.Fatalf("Authenticate() = %v", err)
	}
	if n := failedLogins(t, pool, "admin"); n != 0 {
		t.Errorf("failed_logins after success = %d, want 0", n)
	}
}

func TestAuthenticateAuditsSuccessAndFailureWithSourceIP(t *testing.T) {
	pool := freshDB(t)
	addUser(t, pool, "admin", testPassword)
	ctx := context.Background()

	_, _ = Authenticate(ctx, pool, "admin", "wrong password here", loginIP)
	if _, err := Authenticate(ctx, pool, "admin", testPassword, loginIP); err != nil {
		t.Fatalf("Authenticate() = %v", err)
	}
	if n := auditCount(t, pool, "auth.login", "failure"); n != 1 {
		t.Errorf("auth.login failure rows = %d, want 1", n)
	}
	if n := auditCount(t, pool, "auth.login", "success"); n != 1 {
		t.Errorf("auth.login success rows = %d, want 1", n)
	}
	var ip string
	if err := pool.QueryRow(ctx, `SELECT host(source_ip) FROM audit_events WHERE outcome = 'success'`).Scan(&ip); err != nil {
		t.Fatalf("reading source_ip: %v", err)
	}
	if ip != loginIP {
		t.Errorf("audited source_ip = %q, want %q", ip, loginIP)
	}
}

// Hostile usernames are refused without reaching SQL unescaped, and an
// overlong name must not break the audit insert.
func TestAuthenticateRefusesOverlongAndHostileUsernames(t *testing.T) {
	pool := freshDB(t)
	addUser(t, pool, "admin", testPassword)
	ctx := context.Background()

	for _, name := range []string{strings.Repeat("a", 300), "admin' OR '1'='1", "admin'--"} {
		if _, err := Authenticate(ctx, pool, name, testPassword, loginIP); !errors.Is(err, ErrInvalidCredentials) {
			t.Errorf("Authenticate(%q) = %v, want ErrInvalidCredentials", name[:min(len(name), 20)], err)
		}
	}
	if n := countRows(t, pool, "users"); n != 1 {
		t.Errorf("users = %d, want the original admin only", n)
	}
}

// A corrupt stored hash is a server fault. It must not look like a bad password.
func TestAuthenticateReportsCorruptStoredHashAsServerError(t *testing.T) {
	pool := freshDB(t)
	addUser(t, pool, "admin", testPassword)
	if _, err := pool.Exec(context.Background(), `UPDATE users SET password_hash = 'garbage'`); err != nil {
		t.Fatalf("corrupting the hash: %v", err)
	}

	_, err := Authenticate(context.Background(), pool, "admin", testPassword, loginIP)
	if !errors.Is(err, argon2id.ErrInvalidHash) {
		t.Errorf("corrupt hash error = %v, want one wrapping argon2id.ErrInvalidHash", err)
	}
	if errors.Is(err, ErrInvalidCredentials) {
		t.Error("a corrupt hash was reported as a bad password")
	}
}

// Parallel guesses must not each get a turn before the lock lands: at most
// maxFailedLogins of them may reach the password check.
func TestAuthenticateLetsOnlyFiveGuessesThroughAParallelBurst(t *testing.T) {
	pool := freshDB(t)
	addUser(t, pool, "admin", testPassword)
	var verifies atomic.Int32
	original := checkPassword
	checkPassword = func(password, encoded string) (bool, error) {
		verifies.Add(1)
		return original(password, encoded)
	}
	t.Cleanup(func() { checkPassword = original })

	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := Authenticate(context.Background(), pool, "admin", "wrong password here", loginIP); err == nil {
				t.Error("a wrong password was accepted")
			}
		}()
	}
	wg.Wait()

	if n := verifies.Load(); n > maxFailedLogins {
		t.Errorf("password checks = %d, want at most %d", n, maxFailedLogins)
	}
	// The database gate may refuse part of the burst before it is counted, so top up
	// with sequential guesses until the account locks.
	for i := 0; i < maxFailedLogins; i++ {
		_, _ = Authenticate(context.Background(), pool, "admin", "wrong password here", loginIP)
	}
	if _, err := Authenticate(context.Background(), pool, "admin", testPassword, loginIP); !errors.Is(err, ErrInvalidCredentials) {
		t.Errorf("correct password after the burst = %v, want ErrInvalidCredentials (locked)", err)
	}
}

// A slow flood must not run unbounded Argon2 checks. A refused check is not a failed guess.
func TestAuthenticateRefusesWhenTheVerifyLimitIsFull(t *testing.T) {
	pool := freshDB(t)
	addUser(t, pool, "admin", testPassword)
	for i := 0; i < maxConcurrentVerifies; i++ {
		verifySlots <- struct{}{}
	}
	t.Cleanup(func() { drainSlots(verifySlots) })

	if _, err := Authenticate(context.Background(), pool, "admin", testPassword, loginIP); !errors.Is(err, ErrBusy) {
		t.Errorf("Authenticate with no free slot = %v, want ErrBusy", err)
	}
	if n := failedLogins(t, pool, "admin"); n != 0 {
		t.Errorf("a refused check was counted as a failed login: failed_logins = %d", n)
	}
}

// drainSlots frees every slot in sem, so a test leaves no slot taken for the next one.
func drainSlots(sem chan struct{}) {
	for len(sem) > 0 {
		<-sem
	}
}

// A flood beyond the database gate is refused before it queries anything, so it
// cannot fill the connection pool, and the refused attempt is not counted.
func TestSignInsBeyondTheDatabaseGateAreRefusedWithoutQuerying(t *testing.T) {
	pool := freshDB(t)
	addUser(t, pool, "admin", testPassword)
	ctx := context.Background()
	for i := 0; i < maxAddressChecks; i++ {
		addressSlots <- struct{}{}
	}
	t.Cleanup(func() { drainSlots(addressSlots) })

	if _, err := Authenticate(ctx, pool, "admin", "wrong password here", loginIP); !errors.Is(err, ErrBusy) {
		t.Fatalf("attempt with the database gate full = %v, want ErrBusy", err)
	}
	var rows int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM login_throttles`).Scan(&rows); err != nil {
		t.Fatalf("counting throttle rows: %v", err)
	}
	if rows != 0 {
		t.Errorf("throttle rows = %d, want none: the refused attempt must not reach the database", rows)
	}
}

// The lock is per account and source address. An attacker on one address must
// not be able to lock the admin out from the operator's address.
func TestAuthenticateLockIsPerAddressSoTheAdminIsNotLockedOutFromElsewhere(t *testing.T) {
	pool := freshDB(t)
	addUser(t, pool, "admin", testPassword)
	ctx := context.Background()
	const attackerIP = "198.51.100.66"
	const operatorIP = "203.0.113.7"

	for i := 0; i < maxFailedLogins; i++ {
		_, _ = Authenticate(ctx, pool, "admin", "wrong password here", attackerIP)
	}
	if _, err := Authenticate(ctx, pool, "admin", testPassword, attackerIP); !errors.Is(err, ErrInvalidCredentials) {
		t.Errorf("attacker's address after its own lock = %v, want ErrInvalidCredentials", err)
	}
	if _, err := Authenticate(ctx, pool, "admin", testPassword, operatorIP); err != nil {
		t.Errorf("operator's address while the attacker is locked = %v, want success", err)
	}
}

// One address may not run unlimited guesses across accounts: its total attempts are capped.
// The refused attempt uses the real account with the right password, so only the cap can refuse it.
func TestAuthenticateCapsOneAddressAcrossAccounts(t *testing.T) {
	pool := freshDB(t)
	addUser(t, pool, "admin", testPassword)
	ctx := context.Background()

	for i := 0; i < maxAttemptsFromIP; i++ {
		_, _ = Authenticate(ctx, pool, fmt.Sprintf("nobody%d", i), "wrong password here", loginIP)
	}
	before := auditCount(t, pool, "auth.throttle", "failure")
	if _, err := Authenticate(ctx, pool, "admin", testPassword, loginIP); !errors.Is(err, ErrInvalidCredentials) {
		t.Errorf("correct password beyond the address cap = %v, want ErrInvalidCredentials", err)
	}
	if after := auditCount(t, pool, "auth.throttle", "failure"); after != before+1 {
		t.Errorf("auth.throttle rows went from %d to %d, want one more for the refused attempt", before, after)
	}
}

// Attempts refused for want of a verify slot still count against their address,
// so a flood of them cannot hold the slots without limit.
func TestBusyAttemptsCountAgainstTheAddress(t *testing.T) {
	pool := freshDB(t)
	addUser(t, pool, "admin", testPassword)
	ctx := context.Background()
	for i := 0; i < maxConcurrentVerifies; i++ {
		verifySlots <- struct{}{}
	}
	t.Cleanup(func() { drainSlots(verifySlots) })

	for i := 0; i < maxAttemptsFromIP-1; i++ {
		if _, err := Authenticate(ctx, pool, "admin", "wrong password here", loginIP); !errors.Is(err, ErrBusy) {
			t.Fatalf("attempt %d with no free slot = %v, want ErrBusy", i+1, err)
		}
	}
	drainSlots(verifySlots)
	if _, err := Authenticate(ctx, pool, "admin", testPassword, loginIP); !errors.Is(err, ErrInvalidCredentials) {
		t.Errorf("correct password after the busy flood = %v, want ErrInvalidCredentials (address capped)", err)
	}
}

// A correct sign-in gives back its own count, so successes never add up to the
// address cap. The address counts failures only.
func TestSuccessfulSignInsDoNotCountAgainstTheAddress(t *testing.T) {
	pool := freshDB(t)
	addUser(t, pool, "admin", testPassword)
	ctx := context.Background()
	for i := 0; i < maxAttemptsFromIP+1; i++ {
		if _, err := Authenticate(ctx, pool, "admin", testPassword, loginIP); err != nil {
			t.Fatalf("sign-in %d = %v, want success", i+1, err)
		}
	}
	var counted int
	if err := pool.QueryRow(ctx, `SELECT COALESCE(sum(failed), 0) FROM login_throttles WHERE scope = 'ip'`).Scan(&counted); err != nil {
		t.Fatalf("reading the address count: %v", err)
	}
	if counted != 0 {
		t.Errorf("address failures after successful sign-ins = %d, want 0", counted)
	}
}

// The address count is a window. Failures from an address whose window has passed
// start a fresh count, so they do not add up to the cap over days.
func TestAddressFailuresStartAFreshCountAfterTheirWindow(t *testing.T) {
	pool := freshDB(t)
	addUser(t, pool, "admin", testPassword)
	ctx := context.Background()
	for i := 0; i < maxAttemptsFromIP-1; i++ {
		_, _ = Authenticate(ctx, pool, fmt.Sprintf("nobody%d", i), "wrong password here", loginIP)
	}
	if _, err := pool.Exec(ctx,
		`UPDATE login_throttles SET window_started_at = now() - interval '16 minutes' WHERE scope = 'ip'`); err != nil {
		t.Fatalf("ending the window: %v", err)
	}
	_, _ = Authenticate(ctx, pool, "nobody-later", "wrong password here", loginIP)
	if _, err := Authenticate(ctx, pool, "admin", testPassword, loginIP); err != nil {
		t.Errorf("correct password in a new window = %v, want success", err)
	}
}

// Every address in one IPv6 /64 shares a throttle bucket, so a client cannot
// escape the cap by changing the low bits of its address.
func TestAddressCapCoversAWholeIPv6Slash64(t *testing.T) {
	pool := freshDB(t)
	addUser(t, pool, "admin", testPassword)
	ctx := context.Background()
	for i := 0; i < maxAttemptsFromIP; i++ {
		_, _ = Authenticate(ctx, pool, fmt.Sprintf("nobody%d", i), "wrong password here", "2001:db8:1:2::1")
	}
	if _, err := Authenticate(ctx, pool, "admin", testPassword, "2001:db8:1:2::99"); !errors.Is(err, ErrInvalidCredentials) {
		t.Errorf("another address in the capped /64 = %v, want ErrInvalidCredentials", err)
	}
	if _, err := Authenticate(ctx, pool, "admin", testPassword, "2001:db8:1:3::1"); err != nil {
		t.Errorf("address in a different /64 = %v, want success", err)
	}
}

// The break-glass unlock clears every sign-in throttle, and it is audited.
// Each address maps to one throttle key: IPv4 as itself, an IPv4-mapped IPv6
// address as its IPv4 form, other IPv6 by its /64, and no address to one bucket.
func TestAddressSubjectKeysEachKindOfAddress(t *testing.T) {
	cases := map[string]string{
		"":                 "unknown",
		"192.0.2.7":        "192.0.2.7",
		"::ffff:192.0.2.7": "192.0.2.7",
		"2001:db8:1:2::1":  "2001:db8:1:2::/64",
		"2001:db8:1:2::99": "2001:db8:1:2::/64",
		"not-an-address":   "not-an-address",
	}
	for in, want := range cases {
		if got := addressSubject(in); got != want {
			t.Errorf("addressSubject(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestBreakGlassUnlockClearsEverySignInThrottle(t *testing.T) {
	pool := freshDB(t)
	addUser(t, pool, "admin", testPassword)
	ctx := context.Background()
	for i := 0; i < maxFailedLogins; i++ {
		_, _ = Authenticate(ctx, pool, "admin", "wrong password here", loginIP)
	}
	if _, err := Authenticate(ctx, pool, "admin", testPassword, loginIP); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("precondition: locked account = %v, want ErrInvalidCredentials", err)
	}

	cleared, err := BreakGlassUnlock(ctx, pool, "operator at the console")
	if err != nil || cleared == 0 {
		t.Fatalf("BreakGlassUnlock() = %d, %v; want some throttles cleared", cleared, err)
	}
	if _, err := Authenticate(ctx, pool, "admin", testPassword, loginIP); err != nil {
		t.Errorf("correct password after the break-glass unlock = %v, want success", err)
	}
	if n := auditCount(t, pool, "auth.throttle.cleared", "success"); n != 1 {
		t.Errorf("auth.throttle.cleared rows = %d, want 1", n)
	}
}

// A break-glass unlock whose audit row cannot be written must leave the throttles in place.
func TestBreakGlassKeepsTheThrottlesWhenItsAuditFails(t *testing.T) {
	pool := freshDB(t)
	addUser(t, pool, "admin", testPassword)
	ctx := context.Background()
	for i := 0; i < maxFailedLogins; i++ {
		_, _ = Authenticate(ctx, pool, "admin", "wrong password here", loginIP)
	}

	tooLong := strings.Repeat("x", 300) // audit_events.actor holds at most 256 characters
	if _, err := BreakGlassUnlock(ctx, pool, tooLong); err == nil {
		t.Fatal("BreakGlassUnlock with an operator the audit cannot store = nil, want an error")
	}
	var rows int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM login_throttles`).Scan(&rows); err != nil {
		t.Fatalf("counting throttles: %v", err)
	}
	if rows == 0 {
		t.Error("throttles were cleared although the unlock could not be audited")
	}
}
