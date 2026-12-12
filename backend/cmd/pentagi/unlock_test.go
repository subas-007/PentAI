package main

import (
	"context"
	"testing"

	"pentagi/backend/internal/store"
	"pentagi/backend/internal/testdb"
)

// The break-glass command clears every sign-in throttle and reports how many.
func TestUnlockSignInsClearsThrottles(t *testing.T) {
	databaseURL := testdb.URL(t)
	pool := testdb.Fresh(t, store.Up)
	if _, err := pool.Exec(context.Background(),
		`INSERT INTO login_throttles (scope, subject, failed, locked_until) VALUES ('ip', '203.0.113.7', 3, now() + interval '15 minutes')`); err != nil {
		t.Fatalf("seeding a throttle: %v", err)
	}

	cleared, err := unlockSignIns(context.Background(), databaseURL)
	if err != nil {
		t.Fatalf("unlockSignIns() = %v", err)
	}
	if cleared != 1 {
		t.Errorf("cleared = %d, want 1", cleared)
	}
}

// Without a database the command must fail, not guess one.
func TestUnlockSignInsNeedsADatabase(t *testing.T) {
	if _, err := unlockSignIns(context.Background(), ""); err == nil {
		t.Error("unlockSignIns with no DATABASE_URL = nil error, want one")
	}
}
