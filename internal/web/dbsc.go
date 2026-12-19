package web

import (
	"net/http"

	passgate "github.com/jgermade/passgate/go"
)

const (
	dbscRegisterPath = "/auth/dbsc/register"
	dbscRefreshPath  = "/auth/dbsc/refresh"
)

// handleDBSCRegister binds a browser-generated public key to the active
// dashboard session via passgate and returns the DBSC session instructions.
func (s *Server) handleDBSCRegister(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cross-Origin-Resource-Policy", "same-origin")
	c, err := r.Cookie(s.cookies.session)
	if err != nil {
		writeJSON(w, http.StatusUnauthorized, passgate.TerminateDBSCInstructions())
		return
	}
	token, sess, instr, err := s.pg.DBSCRegister(r.Context(), c.Value, r.Header.Get("Secure-Session-Response"))
	if err != nil {
		s.log.Warn("dbsc registration failed; revoking session", "ip", s.clientIP(r), "err", err)
		s.clearCookie(w, s.cookies.session)
		writeJSON(w, http.StatusUnauthorized, passgate.TerminateDBSCInstructions())
		return
	}
	s.log.Info("dbsc session bound", "user_id", sess.UserID, "alg", sess.DBSCAlg, "ip", s.clientIP(r))
	s.setCookie(w, s.cookies.session, token, sess.ExpiresAt)
	writeJSON(w, http.StatusOK, instr)
}

// handleDBSCRefresh delegates W3C DBSC challenge issuance and proof
// verification to passgate.
func (s *Server) handleDBSCRefresh(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cross-Origin-Resource-Policy", "same-origin")
	out := s.pg.DBSCRefresh(r.Context(), r.Header.Get("Sec-Secure-Session-Id"), r.Header.Get("Secure-Session-Response"))
	switch out.Kind {
	case passgate.DBSCRefreshChallenge:
		w.Header().Set("Secure-Session-Challenge", out.ChallengeHeader)
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusForbidden)
	case passgate.DBSCRefreshRefreshed:
		s.setCookie(w, s.cookies.session, out.CookieToken, out.Session.ExpiresAt)
		writeJSON(w, http.StatusOK, out.Instructions)
	default:
		s.clearCookie(w, s.cookies.session)
		writeJSON(w, http.StatusUnauthorized, out.Instructions)
	}
}
