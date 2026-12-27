package web

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/jgermade/intergate/internal/settings"
	"github.com/jgermade/intergate/internal/store"
)

// How long sessions last. Those bound to their device (DBSC) keep a short
// cookie that the browser renews with its key. The rest last as long as the
// owners choose in the Admin page's Sessions tab, counted from their last
// use. passgate allows 10 minutes at most for its cookies, so the longer
// lifetimes are given here and in passgateStoreAdapter.

// sessionTTL is how long the cookie of sess lasts.
func (s *Server) sessionTTL(sess *store.Session) time.Duration {
	if sess.DeviceBound() {
		return s.cfg.Auth.EffectiveSessionCookieTTL()
	}
	return s.settings.UnboundTTL()
}

// extendUnbound lets sess, in use now, last its whole lifetime again if it
// is not bound to its device. It returns when it ends, if that changed: not
// at every request, but once half of a short lifetime, or a twelfth of a
// longer one, has gone by.
func (s *Server) extendUnbound(ctx context.Context, sess *store.Session) (time.Time, bool) {
	if sess.DeviceBound() || sess.PrevTokenUsed || !sess.ExpiresAt.Before(sess.AbsoluteExpiresAt) {
		return time.Time{}, false
	}
	ttl := s.settings.UnboundTTL()
	due := ttl / 2
	if ttl > s.cfg.Auth.EffectiveSessionCookieTTL() {
		due = ttl / 12 * 11
	}
	if sess.ExpiresAt.Sub(s.now()) >= due {
		return time.Time{}, false
	}
	exp, updated, err := s.store.ExtendUnboundSession(ctx, sess.ID, ttl, s.cfg.Auth.EffectiveSessionIdleTTL())
	if err != nil {
		s.log.Warn("extend unbound session", "err", err)
		return time.Time{}, false
	}
	return exp, updated
}

// sessionView tells the Account page about the session it is open in.
type sessionView struct {
	// Bound tells whether the browser bound it to the device (DBSC).
	Bound bool `json:"bound"`
	// Idle is how long it lasts without use, in minutes.
	Idle int `json:"idle_minutes"`
}

func (s *Server) sessionView(sess *store.Session) sessionView {
	if sess.DeviceBound() {
		return sessionView{Bound: true, Idle: minutes(s.cfg.Auth.EffectiveSessionIdleTTL())}
	}
	return sessionView{Idle: minutes(s.settings.UnboundTTL())}
}

// sessionsView is how long sessions last, in minutes.
type sessionsView struct {
	Unbound int   `json:"unbound_minutes"`
	Choices []int `json:"choices"`
	// Idle and Max are the configuration file's limits: without use for
	// bound sessions, and since the sign-in for all.
	Idle int `json:"idle_minutes"`
	Max  int `json:"max_minutes"`
	// Editable is set for owners.
	Editable bool `json:"editable"`
}

func minutes(d time.Duration) int { return int(d / time.Minute) }

func (s *Server) sessionsView(a *authInfo) sessionsView {
	v := sessionsView{
		Unbound:  minutes(s.settings.UnboundTTL()),
		Idle:     minutes(s.cfg.Auth.EffectiveSessionIdleTTL()),
		Max:      minutes(s.cfg.Auth.EffectiveSessionMaxTTL()),
		Editable: a.Role == store.RoleOwner,
	}
	for _, ttl := range s.settings.UnboundChoices() {
		v.Choices = append(v.Choices, minutes(ttl))
	}
	return v
}

func (s *Server) handleAdminSessions(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.sessionsView(currentAuth(r)))
}

func (s *Server) sessionsOwner(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if currentAuth(r).Role != store.RoleOwner {
			jsonError(w, http.StatusForbidden, "Only owners can change how long sessions last.")
			return
		}
		next(w, r)
	}
}

func (s *Server) handleAdminSessionsChange(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Unbound int `json:"unbound_minutes"`
	}
	if !decode(w, r, &req) {
		return
	}
	a := currentAuth(r)
	err := s.settings.SetUnboundTTL(r.Context(), time.Duration(req.Unbound)*time.Minute)
	var inputErr *settings.InputError
	switch {
	case errors.As(err, &inputErr):
		jsonError(w, http.StatusBadRequest, err.Error())
		return
	case err != nil:
		s.internalError(w, "change how long sessions last", err)
		return
	}
	s.log.Info("unbound session lifetime changed", "minutes", req.Unbound, "by", a.User.Email)
	writeJSON(w, http.StatusOK, s.sessionsView(a))
}
