package web

import (
	"encoding/json"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
)

const (
	stepUpTTL    = 2 * time.Minute
	stepUpHeader = "X-Step-Up-Token"
)

// stepUpStore keeps short-lived, single-use passkey step-up grants bound to
// a session and user.
type stepUpStore struct {
	mu     sync.Mutex
	grants map[string]stepUpGrant
}

type stepUpGrant struct {
	sessionID string
	userID    int64
	expires   time.Time
}

func newStepUpStore() *stepUpStore {
	return &stepUpStore{grants: map[string]stepUpGrant{}}
}

func (st *stepUpStore) issue(sessionID string, userID int64, now time.Time) string {
	st.mu.Lock()
	defer st.mu.Unlock()
	if len(st.grants) > 1024 {
		for tok, g := range st.grants {
			if !now.Before(g.expires) {
				delete(st.grants, tok)
			}
		}
	}
	tok := randomString(32)
	st.grants[tok] = stepUpGrant{sessionID: sessionID, userID: userID, expires: now.Add(stepUpTTL)}
	return tok
}

// consume validates and burns token so it can only authorize one sensitive
// action on the matching session and user before expiring.
func (st *stepUpStore) consume(token, sessionID string, userID int64, now time.Time) bool {
	if token == "" {
		return false
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	g, ok := st.grants[token]
	if !ok {
		return false
	}
	delete(st.grants, token)
	return g.sessionID == sessionID && g.userID == userID && now.Before(g.expires)
}

func (st *stepUpStore) revokeSession(sessionID string) {
	if sessionID == "" {
		return
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	for tok, g := range st.grants {
		if g.sessionID == sessionID {
			delete(st.grants, tok)
		}
	}
}

func (s *Server) startStepUpCeremony(w http.ResponseWriter, c passkeyCeremony) {
	s.setCookie(w, s.cookies.stepUp, s.signer.sign("passkey-step-up", c, passkeyCeremonyTTL), s.now().Add(passkeyCeremonyTTL))
}

func (s *Server) finishStepUpCeremony(w http.ResponseWriter, r *http.Request) (*passkeyCeremony, bool) {
	c, err := r.Cookie(s.cookies.stepUp)
	if err != nil {
		return nil, false
	}
	s.clearCookie(w, s.cookies.stepUp)
	var pc passkeyCeremony
	if s.signer.verify("passkey-step-up", c.Value, &pc) != nil || !s.nonces.use("passkey-step-up:"+pc.Session.Challenge, s.now().Add(passkeyCeremonyTTL)) {
		return nil, false
	}
	return &pc, true
}

func (s *Server) handleStepUpOptions(w http.ResponseWriter, r *http.Request) {
	a := currentAuth(r)
	pu, err := s.passkeyUser(r.Context(), a.User)
	if err != nil {
		s.internalError(w, "load passkeys", err)
		return
	}
	if len(pu.creds) == 0 {
		jsonError(w, http.StatusBadRequest, "You don't have any passkeys registered.")
		return
	}
	assertion, session, err := s.webauthn.BeginLogin(pu, webauthn.WithUserVerification(protocol.VerificationRequired))
	if err != nil {
		s.log.Error("begin passkey step-up", "user_id", a.User.ID, "err", err)
		jsonError(w, http.StatusInternalServerError, "Passkey verification is not available right now.")
		return
	}
	s.startStepUpCeremony(w, passkeyCeremony{Session: *session, UserID: a.User.ID})
	writeJSON(w, http.StatusOK, assertion)
}

func (s *Server) handleStepUp(w http.ResponseWriter, r *http.Request) {
	a := currentAuth(r)
	pc, ok := s.finishStepUpCeremony(w, r)
	if !ok || pc.UserID != a.User.ID {
		jsonError(w, http.StatusBadRequest, "This verification attempt expired. Please try again.")
		return
	}
	pu, err := s.passkeyUser(r.Context(), a.User)
	if err != nil {
		s.internalError(w, "load passkeys", err)
		return
	}
	cred, err := s.webauthn.FinishLogin(pu, pc.Session, r)
	if err != nil {
		s.log.Info("passkey step-up failed", "user_id", a.User.ID, "ip", s.clientIP(r), "err", err)
		jsonError(w, http.StatusForbidden, "Your passkey could not be verified. Please try again.")
		return
	}
	if cred.Authenticator.CloneWarning {
		s.log.Warn("passkey step-up refused: signature counter went backwards (cloned authenticator?)", "user_id", a.User.ID, "credential", cred.ID)
		jsonError(w, http.StatusForbidden, "This passkey looks cloned and was refused.")
		return
	}
	if !cred.Flags.UserVerified {
		s.log.Warn("passkey step-up refused: user verification missing", "user_id", a.User.ID)
		jsonError(w, http.StatusForbidden, "User verification is required for this action.")
		return
	}
	if data, err := json.Marshal(cred); err == nil {
		if err := s.store.UpdatePasskeyUse(r.Context(), cred.ID, data, deviceOf(r.UserAgent())); err != nil {
			s.log.Error("update passkey", "err", err)
		}
	}

	// Rotate the session ID, cookie token and CSRF token on privilege elevation.
	oldID := a.Session.ID
	newToken, rotated, err := s.store.RotateSession(
		r.Context(), oldID,
		s.cfg.Auth.EffectiveSessionCookieTTL(),
		s.cfg.Auth.EffectiveSessionIdleTTL(),
	)
	if err != nil {
		s.internalError(w, "rotate session", err)
		return
	}
	s.stepUp.revokeSession(oldID)
	s.dbsc.revoke("reg", oldID)
	s.setCookie(w, s.cookies.session, newToken, rotated.ExpiresAt)
	w.Header().Set("X-CSRF-Token", rotated.CSRFToken)

	grant := s.stepUp.issue(rotated.ID, a.User.ID, s.now())
	s.log.Info("passkey step-up verified", "user_id", a.User.ID, "ip", s.clientIP(r))
	writeJSON(w, http.StatusOK, map[string]string{
		"step_up_token": grant,
		"csrf":          rotated.CSRFToken,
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
		if !s.stepUp.consume(token, a.Session.ID, a.User.ID, s.now()) {
			writeJSON(w, http.StatusForbidden, apiError{
				Error:          "Confirm with your passkey to continue.",
				StepUpRequired: true,
			})
			return
		}
		next(w, r)
	}
}
