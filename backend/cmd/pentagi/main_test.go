package main

import (
	"context"
	"errors"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"pentagi/backend/internal/auth"
	"pentagi/backend/internal/config"
	"pentagi/backend/internal/store"
	"pentagi/backend/internal/testdb"
)

const smokePassword = "correct horse battery"

// smokeConfig returns a config that listens on a free loopback port and serves
// a one-page web UI from a temporary directory.
func smokeConfig(t *testing.T, databaseURL string) config.Config {
	t.Helper()
	web := t.TempDir()
	if err := os.WriteFile(filepath.Join(web, "index.html"), []byte("<html>pentagi app</html>"), 0o600); err != nil {
		t.Fatalf("writing index.html: %v", err)
	}
	return config.Config{
		DatabaseURL:          databaseURL,
		MigrationDatabaseURL: databaseURL,
		AdminUser:            "admin",
		AdminPassword:        smokePassword,
		ListenAddr:           "127.0.0.1:0",
		SPADir:               web,
	}
}

// listen claims a loopback port. The test closes it if run never takes it over.
func listen(t *testing.T) net.Listener {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	return ln
}

// TestRunServesTheAPIAndTheAppAndBootstrapsTheAdmin is the end-to-end smoke
// test: migrate, bootstrap the admin, serve the API and the app, then shut down.
func TestRunServesTheAPIAndTheAppAndBootstrapsTheAdmin(t *testing.T) {
	databaseURL := testdb.URL(t)
	testdb.Fresh(t, store.Up)
	cfg := smokeConfig(t, databaseURL)
	ln := listen(t)

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- run(ctx, cfg, ln) }()

	client := &http.Client{Timeout: 10 * time.Second}
	base := "http://" + ln.Addr().String()

	health, err := client.Get(base + "/healthz")
	if err != nil {
		t.Fatalf("GET /healthz: %v", err)
	}
	_ = health.Body.Close()
	if health.StatusCode != http.StatusOK {
		t.Errorf("GET /healthz = %d, want 200", health.StatusCode)
	}

	app, err := client.Get(base + "/flows/7")
	if err != nil {
		t.Fatalf("GET /flows/7: %v", err)
	}
	_ = app.Body.Close()
	if app.StatusCode != http.StatusOK {
		t.Errorf("GET /flows/7 = %d, want the app shell", app.StatusCode)
	}

	login, err := client.Post(base+"/api/v1/auth/login", "application/json",
		strings.NewReader(`{"username":"admin","password":"`+smokePassword+`"}`))
	if err != nil {
		t.Fatalf("POST login: %v", err)
	}
	_ = login.Body.Close()
	if login.StatusCode != http.StatusOK {
		t.Errorf("bootstrap admin login = %d, want 200", login.StatusCode)
	}

	cancel()
	if err := <-done; err != nil {
		t.Errorf("run() after shutdown = %v, want nil", err)
	}
}

// Startup must fail closed on a weak admin password, before serving anything.
func TestRunRefusesAWeakAdminPasswordOnFirstStart(t *testing.T) {
	databaseURL := testdb.URL(t)
	testdb.Fresh(t, store.Up)
	cfg := smokeConfig(t, databaseURL)
	cfg.AdminPassword = "short"
	ln := listen(t)

	err := run(context.Background(), cfg, ln)
	if !errors.Is(err, auth.ErrPasswordPolicy) {
		t.Errorf("run() with a weak admin password = %v, want ErrPasswordPolicy", err)
	}
}

// With a tool engine configured, startup must refuse to serve when the engine cannot
// be prepared. Here the engine's certificates are missing.
func TestRunServesNothingWhenTheToolEngineCannotBePrepared(t *testing.T) {
	databaseURL := testdb.URL(t)
	testdb.Fresh(t, store.Up)
	cfg := smokeConfig(t, databaseURL)
	cfg.DockerHost = "tcp://127.0.0.1:2376"
	cfg.DockerCertPath = t.TempDir() // holds no certificates
	ln := listen(t)

	err := run(context.Background(), cfg, ln)
	if err == nil || !strings.Contains(err.Error(), "connecting to the tool engine") {
		t.Fatalf("run() with unusable engine certificates = %v, want the engine refused before serving", err)
	}
}
