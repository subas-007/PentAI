package httpapi

import (
	"errors"
	"net/http"

	"pentagi/backend/internal/auth"
)

func healthz(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (s *Server) login(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if !decodeJSON(w, r, &in) {
		return
	}
	user, err := auth.Authenticate(r.Context(), s.pool, in.Username, in.Password, clientIP(r))
	if errors.Is(err, auth.ErrInvalidCredentials) {
		writeError(w, http.StatusUnauthorized, auth.ErrInvalidCredentials.Error())
		return
	}
	if errors.Is(err, auth.ErrBusy) {
		writeBusy(w)
		return
	}
	if err != nil {
		serverError(w, r, err)
		return
	}
	// A new token on sign-in stops session fixation.
	if err := s.sessions.RenewToken(r.Context()); err != nil {
		serverError(w, r, err)
		return
	}
	s.sessions.Put(r.Context(), keyUserID, user.ID)
	s.sessions.Put(r.Context(), keySessionVersion, user.SessionVersion)
	writeJSON(w, http.StatusOK, accountJSON(user))
}

func (s *Server) me(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, accountJSON(userFrom(r.Context())))
}

func (s *Server) logout(w http.ResponseWriter, r *http.Request) {
	if err := s.sessions.Destroy(r.Context()); err != nil {
		serverError(w, r, err)
		return
	}
	if err := auth.Audit(r.Context(), s.pool, userFrom(r.Context()).Username, "auth.logout", "success", clientIP(r)); err != nil {
		serverError(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) changePassword(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Current string `json:"current"`
		New     string `json:"new"`
	}
	if !decodeJSON(w, r, &in) {
		return
	}
	version, err := auth.ChangePassword(r.Context(), s.pool, userFrom(r.Context()).ID, in.Current, in.New, clientIP(r))
	switch {
	case errors.Is(err, auth.ErrInvalidCredentials):
		// 400, not 401: a 401 would make the UI treat the session as expired.
		writeJSON(w, http.StatusBadRequest, map[string]string{
			"error": "current password is incorrect",
			"code":  "current_password_incorrect",
		})
		return
	case errors.Is(err, auth.ErrPasswordPolicy):
		writeJSON(w, http.StatusBadRequest, map[string]string{
			"error": err.Error(),
			"code":  "password_policy",
		})
		return
	case errors.Is(err, auth.ErrPasswordUnchanged):
		writeJSON(w, http.StatusBadRequest, map[string]string{
			"error": err.Error(),
			"code":  "password_unchanged",
		})
		return
	case errors.Is(err, auth.ErrBusy):
		writeBusy(w)
		return
	case err != nil:
		serverError(w, r, err)
		return
	}
	if err := s.sessions.RenewToken(r.Context()); err != nil {
		serverError(w, r, err)
		return
	}
	s.sessions.Put(r.Context(), keySessionVersion, version)
	w.WriteHeader(http.StatusNoContent)
}

// writeBusy answers when the server is at its password-check limit. The refused
// attempt still counts against its address, so each retry spends that budget.
func writeBusy(w http.ResponseWriter) {
	w.Header().Set("Retry-After", "2")
	writeJSON(w, http.StatusTooManyRequests, map[string]string{
		"error": "too many sign-in checks in progress, try again shortly",
		"code":  "busy",
	})
}

func accountJSON(u auth.User) map[string]any {
	return map[string]any{
		"username":             u.Username,
		"must_change_password": u.MustChangePassword,
	}
}
