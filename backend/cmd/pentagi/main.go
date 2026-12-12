// Command pentagi runs the PentAGI control plane: the REST API and the web UI.
package main

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"pentagi/backend/internal/auth"
	"pentagi/backend/internal/config"
	"pentagi/backend/internal/httpapi"
	"pentagi/backend/internal/sandbox"
	"pentagi/backend/internal/store"
)

const shutdownTimeout = 10 * time.Second

func main() {
	slog.SetDefault(slog.New(slog.NewJSONHandler(os.Stdout, nil)))

	if len(os.Args) == 2 && os.Args[1] == "unlock-sign-ins" {
		cleared, err := unlockSignIns(context.Background(), os.Getenv("DATABASE_URL"))
		if err != nil {
			slog.Error("unlock failed", "err", err)
			os.Exit(1)
		}
		slog.Info("sign-in throttles cleared", "count", cleared)
		return
	}

	cfg, err := config.Load(os.Getenv)
	if err != nil {
		slog.Error("invalid configuration", "err", err)
		os.Exit(1)
	}
	ln, err := net.Listen("tcp", cfg.ListenAddr)
	if err != nil {
		slog.Error("cannot listen", "addr", cfg.ListenAddr, "err", err)
		os.Exit(1)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	err = run(ctx, cfg, ln)
	stop()
	if err != nil {
		slog.Error("server stopped with an error", "err", err)
		os.Exit(1)
	}
}

// run migrates the database, bootstraps the admin and serves until ctx is
// cancelled. Nothing is served until the admin is in place, so a refused
// bootstrap leaves the server down rather than half up.
func run(ctx context.Context, cfg config.Config, ln net.Listener) error {
	if err := store.Up(cfg.MigrationDatabaseURL); err != nil {
		return fmt.Errorf("migrating the database: %w", err)
	}
	pool, err := pgxpool.New(ctx, cfg.DatabaseURL)
	if err != nil {
		return fmt.Errorf("connecting to the database: %w", err)
	}
	defer pool.Close()

	created, err := auth.BootstrapAdmin(ctx, pool, cfg.AdminUser, cfg.AdminPassword)
	if err != nil {
		return fmt.Errorf("bootstrapping the admin: %w", err)
	}
	if created {
		slog.Info("bootstrap admin created; it must change its password at first sign-in", "username", cfg.AdminUser)
	}

	// Leftovers from an earlier backend are cleared before anything is served. A failure
	// here keeps the server down, because a leftover container would run without limits.
	if cfg.DockerHost != "" {
		if err := reapFlows(ctx, cfg); err != nil {
			return err
		}
	}

	var web fs.FS
	if cfg.SPADir != "" {
		web = os.DirFS(cfg.SPADir)
	}
	api, err := httpapi.NewServer(pool, cfg.UseTLS, web)
	if err != nil {
		return err
	}
	defer api.Close()

	srv := &http.Server{
		Handler:           api.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       120 * time.Second,
	}
	served := make(chan error, 1)
	go func() {
		if cfg.UseTLS {
			served <- srv.ServeTLS(ln, cfg.TLSCertPath, cfg.TLSKeyPath)
			return
		}
		served <- srv.Serve(ln)
	}()

	select {
	case err := <-served:
		// The server stopped on its own. A clean stop only comes from Shutdown.
		return err
	case <-ctx.Done():
	}

	shutdownCtx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
	defer cancel()
	if err := srv.Shutdown(shutdownCtx); err != nil {
		return fmt.Errorf("shutting down: %w", err)
	}
	return nil
}

// reapFlows clears the containers and networks an earlier backend left running.
func reapFlows(ctx context.Context, cfg config.Config) error {
	cli, err := sandbox.NewEngineClient(cfg.DockerHost, cfg.DockerCertPath)
	if err != nil {
		return fmt.Errorf("connecting to the tool engine: %w", err)
	}
	defer func() { _ = cli.Close() }()

	reapCtx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	if err := sandbox.ReapFlowResources(reapCtx, cli); err != nil {
		return fmt.Errorf("clearing leftover flow resources: %w", err)
	}
	slog.Info("leftover flow resources cleared")
	return nil
}

// unlockSignIns is the break-glass path: it clears every sign-in throttle, and the
// clearing is audited. It needs only DATABASE_URL, so it works while the server is down.
func unlockSignIns(ctx context.Context, databaseURL string) (int64, error) {
	if databaseURL == "" {
		return 0, errors.New("DATABASE_URL is required")
	}
	pool, err := pgxpool.New(ctx, databaseURL)
	if err != nil {
		return 0, fmt.Errorf("connecting to the database: %w", err)
	}
	defer pool.Close()
	return auth.BreakGlassUnlock(ctx, pool, "operator: unlock-sign-ins")
}
