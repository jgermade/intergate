package web

import (
	"errors"
	"io"
	"net/http"
	"strings"

	passgate "github.com/jgermade/passgate/go"
)

const stepUpHeader = passgate.StepUpHeader

func (s *Server) handleStepUpOptions(w http.ResponseWriter, r *http.Request) {
	a := currentAuth(r)
	assertion, ceremonyCookie, err := s.pg.BeginStepUp(r.Context(), toPGUser(a.User))
	if err != nil {
		if errors.Is(err, passgate.ErrNotFound) {
			jsonError(w, http.StatusBadRequest, "You don't have any passkeys registered.")
			return
		}
		s.log.Error("begin passkey step-up", "user_id", a.User.ID, "err", err)
		jsonError(w, http.StatusInternalServerError, "Passkey verification is not available right now.")
		return
	}
	s.setCookie(w, s.cookies.stepUp, ceremonyCookie, s.now().Add(passkeyCeremonyTTL))
	writeJSON(w, http.StatusOK, assertion)
}

func (s *Server) handleStepUp(w http.ResponseWriter, r *http.Request) {
	a := currentAuth(r)
	c, err := r.Cookie(s.cookies.stepUp)
	if err != nil {
		jsonError(w, http.StatusBadRequest, "This verification attempt expired. Please try again.")
		return
	}
	s.clearCookie(w, s.cookies.stepUp)
	body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		jsonError(w, http.StatusBadRequest, "This verification attempt expired. Please try again.")
		return
	}
	res, err := s.pg.FinishStepUp(r.Context(), toPGSession(a.Session), toPGUser(a.User), c.Value, body)
	if err != nil {
		switch {
		case errors.Is(err, passgate.ErrInvalidInput):
			jsonError(w, http.StatusBadRequest, "This verification attempt expired. Please try again.")
		case errors.Is(err, passgate.ErrWebAuthn), errors.Is(err, passgate.ErrForbidden):
			s.log.Info("passkey step-up failed", "user_id", a.User.ID, "ip", s.clientIP(r), "err", err)
			jsonError(w, http.StatusForbidden, "Your passkey could not be verified. Please try again.")
		default:
			s.internalError(w, "finish step-up", err)
		}
		return
	}
	s.setCookie(w, s.cookies.session, res.CookieToken, res.Session.ExpiresAt)
	w.Header().Set("X-CSRF-Token", res.Session.CSRFToken)
	s.log.Info("passkey step-up verified", "user_id", a.User.ID, "ip", s.clientIP(r))
	writeJSON(w, http.StatusOK, map[string]string{
		"step_up_token": res.StepUpToken,
		"csrf":          res.Session.CSRFToken,
	})
}

// requireStepUp demands a recent, single-use passkey verification for
// sensitive actions whenever passkeys are enabled and the user has at least
// one passkey registered.
func (s *Server) requireStepUp(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if s.webauthn == nil {
			next(w, r)
			return
		}
		a := currentAuth(r)
		if a == nil {
			jsonError(w, http.StatusUnauthorized, "Your session has ended. Please sign in again.")
			return
		}
		token := strings.TrimSpace(r.Header.Get(stepUpHeader))
		if err := s.pg.VerifyStepUp(r.Context(), toPGSession(a.Session), toPGUser(a.User), token); err != nil {
			if errors.Is(err, passgate.ErrStepUpRequired) {
				writeJSON(w, http.StatusForbidden, apiError{
					Error:          "Confirm with your passkey to continue.",
					StepUpRequired: true,
				})
				return
			}
			s.internalError(w, "verify step-up", err)
			return
		}
		next(w, r)
	}
}
