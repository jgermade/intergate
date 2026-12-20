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

func (s *Server) handleStepUpEmailStart(w http.ResponseWriter, r *http.Request) {
	a := currentAuth(r)
	email, flowCookie, err := s.pg.StartStepUpEmail(r.Context(), toPGSession(a.Session), toPGUser(a.User), s.clientIP(r), r.Header.Get("Accept-Language"))
	if err != nil {
		switch {
		case errors.Is(err, passgate.ErrRateLimited):
			jsonError(w, http.StatusTooManyRequests, "Too many codes requested. Wait a few minutes and try again.")
		case errors.Is(err, passgate.ErrForbidden):
			jsonError(w, http.StatusForbidden, "Email confirmation is not available for this account.")
		default:
			s.internalError(w, "start email step-up", err)
		}
		return
	}
	s.setCookie(w, s.cookies.stepUpEmail, flowCookie, s.now().Add(s.cfg.Auth.Email.CodeTTL))
	writeJSON(w, http.StatusOK, map[string]string{"email": email})
}

func (s *Server) handleStepUpEmailFinish(w http.ResponseWriter, r *http.Request) {
	a := currentAuth(r)
	var req struct {
		Code string `json:"code"`
	}
	if !decode(w, r, &req) {
		return
	}
	c, err := r.Cookie(s.cookies.stepUpEmail)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, apiError{Error: "This confirmation code expired. Ask for a new one.", Expired: true})
		return
	}
	res, err := s.pg.FinishStepUpEmail(r.Context(), toPGSession(a.Session), toPGUser(a.User), c.Value, req.Code)
	if err != nil {
		switch {
		case errors.Is(err, passgate.ErrInvalidCode):
			jsonError(w, http.StatusUnauthorized, "That code is not right. Check your email and try again.")
		case errors.Is(err, passgate.ErrCodeExpired):
			s.clearCookie(w, s.cookies.stepUpEmail)
			writeJSON(w, http.StatusUnauthorized, apiError{Error: "That code has expired or was tried too many times. Ask for a new one.", Expired: true})
		case errors.Is(err, passgate.ErrInvalidInput):
			s.clearCookie(w, s.cookies.stepUpEmail)
			writeJSON(w, http.StatusBadRequest, apiError{Error: "This confirmation code expired. Ask for a new one.", Expired: true})
		default:
			s.internalError(w, "finish email step-up", err)
		}
		return
	}
	s.clearCookie(w, s.cookies.stepUpEmail)
	s.setCookie(w, s.cookies.session, res.CookieToken, res.Session.ExpiresAt)
	w.Header().Set("X-CSRF-Token", res.Session.CSRFToken)
	s.log.Info("email step-up verified", "user_id", a.User.ID, "ip", s.clientIP(r))
	writeJSON(w, http.StatusOK, map[string]string{
		"step_up_token": res.StepUpToken,
		"csrf":          res.Session.CSRFToken,
	})
}

// requireStepUp demands a recent, single-use verification (passkey, or email
// code fallback when email delivery is configured) for sensitive actions
// whenever passkeys are enabled and the user has at least one passkey
// registered.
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
		keys, err := s.store.PasskeysByUser(r.Context(), a.User.ID)
		if err != nil {
			s.internalError(w, "load passkeys", err)
			return
		}
		if len(keys) == 0 {
			next(w, r)
			return
		}
		token := strings.TrimSpace(r.Header.Get(stepUpHeader))
		if err := s.pg.VerifyStepUp(r.Context(), toPGSession(a.Session), toPGUser(a.User), token); err != nil {
			if errors.Is(err, passgate.ErrStepUpRequired) {
				methods := []string{"passkey"}
				if s.settings.EmailEnabled() {
					methods = append(methods, "email")
				}
				writeJSON(w, http.StatusForbidden, apiError{
					Error:          "Confirm your identity to continue.",
					StepUpRequired: true,
					StepUpMethods:  methods,
				})
				return
			}
			s.internalError(w, "verify step-up", err)
			return
		}
		next(w, r)
	}
}
