// Package httpapi serves the REST API used by the web UI and by automation.
package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"github.com/alexedwards/scs/pgxstore"
	"github.com/alexedwards/scs/v2"
	"github.com/jackc/pgx/v5/pgxpool"

	"pentagi/backend/internal/auth"
	"pentagi/backend/internal/engine"
	"pentagi/backend/internal/flowstore"
)

// sessionName is the __Host- prefix, which forces Secure, Path=/ and no Domain.
const sessionName = "__Host-pentagi_session"

const (
	keyUserID         = "user_id"
	keySessionVersion = "session_version"
	// maxBodyBytes caps every request body. The largest legitimate body is a
	// login or password change, well under this.
	maxBodyBytes = 4096
)

// Server holds the session state and database access for the API.
type Server struct {
	pool     *pgxpool.Pool
	sessions *scs.SessionManager
	store    *pgxstore.PostgresStore
	useTLS   bool
	web      fs.FS
	index    []byte
	flows    *flowstore.Store
	engine   *engine.Engine
}

// AttachFlows enables the flow routes. Until it is called they answer 503. Call it before the
// handler serves requests.
func (s *Server) AttachFlows(flows *flowstore.Store, eng *engine.Engine) {
	s.flows = flows
	s.engine = eng
}

// NewServer returns a server whose sessions are stored in Postgres. A non-nil
// web serves the built UI; it must contain index.html, or startup fails.
func NewServer(pool *pgxpool.Pool, useTLS bool, web fs.FS) (*Server, error) {
	var index []byte
	if web != nil {
		var err error
		if index, err = fs.ReadFile(web, "index.html"); err != nil {
			return nil, fmt.Errorf("web UI has no index.html: %w", err)
		}
	}
	store := pgxstore.New(pool)
	sessions := scs.New()
	sessions.Store = store
	sessions.Lifetime = 8 * time.Hour
	sessions.IdleTimeout = 15 * time.Minute
	sessions.Cookie.Name = sessionName
	sessions.Cookie.Path = "/"
	sessions.Cookie.HttpOnly = true
	sessions.Cookie.Secure = true
	sessions.Cookie.SameSite = http.SameSiteStrictMode
	return &Server{pool: pool, sessions: sessions, store: store, useTLS: useTLS, web: web, index: index}, nil
}

// Close stops the session cleanup goroutine.
func (s *Server) Close() {
	s.store.StopCleanup()
}

// Handler returns the API. Routes are deny by default: a route without the
// session check is public, and the only public routes are listed here.
// route is one API route. A route is protected unless it is marked public, so a route added later
// without a session check cannot be reached anonymously.
type route struct {
	pattern         string
	handler         http.HandlerFunc
	public          bool // served without a session
	allowMustChange bool // served while a forced password change is still pending
}

// routes is the complete API. Add a route here, and it is protected by default.
func (s *Server) routes() []route {
	return []route{
		{pattern: "GET /healthz", handler: healthz, public: true},
		{pattern: "POST /api/v1/auth/login", handler: s.login, public: true},
		{pattern: "GET /api/v1/auth/me", handler: s.me, allowMustChange: true},
		{pattern: "POST /api/v1/auth/logout", handler: s.logout, allowMustChange: true},
		{pattern: "POST /api/v1/auth/password", handler: s.changePassword, allowMustChange: true},
		{pattern: "POST /api/v1/flows", handler: s.withFlows(s.createFlow)},
		{pattern: "GET /api/v1/flows", handler: s.withFlows(s.listFlows)},
		{pattern: "GET /api/v1/flows/{id}", handler: s.withFlows(s.getFlow)},
		{pattern: "POST /api/v1/flows/{id}/start", handler: s.withFlows(s.startFlow)},
		{pattern: "POST /api/v1/flows/{id}/stop", handler: s.withFlows(s.stopFlow)},
		{pattern: "POST /api/v1/flows/{id}/answer", handler: s.withFlows(s.answerFlow)},
		{pattern: "GET /api/v1/flows/{id}/subtasks", handler: s.withFlows(s.listSubtasks)},
		{pattern: "GET /api/v1/flows/{id}/events", handler: s.withFlows(s.streamEvents)},
		{pattern: "POST /api/v1/approvals/{id}", handler: s.withFlows(s.decideApproval)},
	}
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	for _, rt := range s.routes() {
		if rt.public {
			mux.Handle(rt.pattern, rt.handler)
			continue
		}
		mux.Handle(rt.pattern, s.requireSession(rt.allowMustChange, rt.handler))
	}
	if s.web != nil {
		// Registered last: the API routes above take precedence over the UI.
		mux.Handle("GET /", spaHandler(s.web, s.index))
	}

	var cop http.CrossOriginProtection
	return secureDefaults(s.useTLS, cop.Handler(s.sessions.LoadAndSave(mux)))
}

// secureDefaults sets the response headers and body cap for every request.
func secureDefaults(useTLS bool, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		if useTLS {
			h.Set("Strict-Transport-Security", "max-age=31536000")
		}
		if strings.HasPrefix(r.URL.Path, "/api/") {
			h.Set("Cache-Control", "no-store")
		}
		r.Body = http.MaxBytesReader(w, r.Body, maxBodyBytes)
		next.ServeHTTP(w, r)
	})
}

type userKey struct{}

// requireSession admits only a live session. It reloads the account on every
// request, so a deleted account or a changed session version ends the session
// at once. When allowMustChange is false, an account that must change its
// password is refused with a machine-readable code.
func (s *Server) requireSession(allowMustChange bool, next http.HandlerFunc) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx := r.Context()
		id := s.sessions.GetString(ctx, keyUserID)
		if id == "" {
			writeError(w, http.StatusUnauthorized, "sign in required")
			return
		}
		user, err := auth.UserByID(ctx, s.pool, id)
		if err != nil && !errors.Is(err, auth.ErrUnknownUser) {
			serverError(w, r, err)
			return
		}
		if errors.Is(err, auth.ErrUnknownUser) || user.SessionVersion != s.sessions.GetInt(ctx, keySessionVersion) {
			if err := s.sessions.Destroy(ctx); err != nil {
				serverError(w, r, err)
				return
			}
			actor := user.Username
			if actor == "" {
				actor = "unknown account" // the account was deleted, so only its session remains
			}
			if err := auth.Audit(ctx, s.pool, actor, "auth.session.revoked", "failure", clientIP(r)); err != nil {
				serverError(w, r, err)
				return
			}
			writeError(w, http.StatusUnauthorized, "sign in required")
			return
		}
		if user.MustChangePassword && !allowMustChange {
			writeJSON(w, http.StatusForbidden, map[string]string{
				"error": "password change required",
				"code":  "must_change_password",
			})
			return
		}
		next(w, r.WithContext(context.WithValue(ctx, userKey{}, user)))
	})
}

// userFrom returns the account that requireSession admitted.
func userFrom(ctx context.Context) auth.User {
	u, _ := ctx.Value(userKey{}).(auth.User)
	return u
}

// clientIP returns the peer address, or "" when it is not an IP.
// shortcut: the peer address only, so behind a reverse proxy this is the
// proxy's address, upgrade with TRUSTED_PROXIES before exposing the API through one.
func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return ""
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return ""
	}
	return addr.String()
}

// decodeJSON reads exactly one JSON object of at most maxBodyBytes with no
// unknown fields. On failure it writes the response and returns false.
func decodeJSON(w http.ResponseWriter, r *http.Request, v any) bool {
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			writeError(w, http.StatusRequestEntityTooLarge, "request body too large")
		} else {
			writeError(w, http.StatusBadRequest, "invalid request body")
		}
		return false
	}
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return false
	}
	return true
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	// The status is already sent, so a failed write has nowhere to go.
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

// serverError logs the cause and returns a generic message, so internal
// detail never reaches the client.
func serverError(w http.ResponseWriter, r *http.Request, err error) {
	slog.ErrorContext(r.Context(), "request failed", "path", r.URL.Path, "err", err)
	writeError(w, http.StatusInternalServerError, "internal error")
}
