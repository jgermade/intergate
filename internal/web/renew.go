package web

import (
	"encoding/json"
	"io"
	"mime"
	"net/http"
	"strings"
	"time"

	"github.com/jgermade/intergate/internal/store"
	"github.com/jgermade/intergate/internal/tunnel"
)

// renewPath is reserved on both the dashboard and tunnel hosts. The dashboard
// authorizes the exact tunnel origin; the tunnel exchanges its one-use grant
// for the ordinary host-only access cookie. No dashboard cookie or token is
// passed to the backend.
const renewPath = "/__intergate/renew"
const renewHeader = "X-Intergate-Renew"

const renewPurpose = "renew-handoff"

type renewalGrant struct {
	Host        string `json:"h"`
	SubdomainID int64  `json:"d"`
	SessionID   string `json:"s"`
	Nonce       string `json:"n"`
	ExpiresAt   int64  `json:"e"`
}

type renewalToken struct {
	Token string `json:"token"`
}

func (s *Server) announceRenewal(w http.ResponseWriter) {
	renewHeaders(w)
	// No underlying request was sent. The caller must renew access and only
	// then decide whether to retry a safe read.
	renewURL := s.cfg.DashboardURL(renewPath)
	// HEAD has no body, so the same challenge is available in headers.
	w.Header().Set("X-Intergate-Access-Required", "1")
	w.Header().Set("X-Intergate-Renew-URL", renewURL)
	writeJSON(w, http.StatusUnauthorized, struct {
		Code     string `json:"code"`
		RenewURL string `json:"renew_url"`
	}{
		Code:     "intergate_access_required",
		RenewURL: renewURL,
	})
}

// renewalTunnel accepts only the configured, exact origin of a live protected
// tunnel, not arbitrary sibling origins, the dashboard, public or unknown
// subdomains, or URLs with a path/query/fragment/userinfo/wrong port.
func (s *Server) renewalTunnel(origin string) *tunnel.Tunnel {
	name, _, ok := s.parseTunnelURL(origin)
	if !ok || origin != s.cfg.TunnelURL(name) {
		return nil
	}
	t := s.registry.Get(name)
	if t == nil || t.Access() == store.AccessPublic {
		return nil
	}
	return t
}

func renewHeaders(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
}

func renewJSON(w http.ResponseWriter, r *http.Request, dst any) bool {
	mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/json" || r.URL.RawQuery != "" {
		jsonError(w, http.StatusBadRequest, "Expected a JSON request without query parameters.")
		return false
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil || dec.Decode(&struct{}{}) != io.EOF {
		jsonError(w, http.StatusBadRequest, "Invalid request.")
		return false
	}
	return true
}

// serveDashboardRenewal is deliberately dispatched before the usual session
// middleware: only the exact registered protected-tunnel origin may ask to
// use the dashboard session. This is the dashboard's sole credentialed CORS
// endpoint. All other API CSRF/origin checks remain unchanged.
func (s *Server) serveDashboardRenewal(w http.ResponseWriter, r *http.Request) {
	renewHeaders(w)
	h := w.Header()
	h.Add("Vary", "Origin")
	h.Add("Vary", "Access-Control-Request-Method")
	h.Add("Vary", "Access-Control-Request-Headers")
	origin := r.Header.Get("Origin")
	t := s.renewalTunnel(origin)
	if len(r.Header.Values("Origin")) != 1 || t == nil {
		jsonError(w, http.StatusForbidden, "Access renewal is not available.")
		return
	}
	h.Set("Access-Control-Allow-Origin", origin)
	h.Set("Access-Control-Allow-Credentials", "true")

	switch r.Method {
	case http.MethodOptions:
		if r.Header.Get("Access-Control-Request-Method") != http.MethodPost ||
			!strings.EqualFold(strings.TrimSpace(r.Header.Get("Access-Control-Request-Headers")), "content-type") {
			jsonError(w, http.StatusForbidden, "Unsupported preflight.")
			return
		}
		h.Set("Access-Control-Allow-Methods", http.MethodPost)
		h.Set("Access-Control-Allow-Headers", "Content-Type")
		w.WriteHeader(http.StatusNoContent)
	case http.MethodPost:
		var body *struct{}
		if !renewJSON(w, r, &body) {
			return
		}
		if body == nil {
			jsonError(w, http.StatusBadRequest, "Invalid request.")
			return
		}
		// Authenticate the dashboard cookie through the same passgate/DBSC
		// middleware as all other dashboard requests. A missing or expired
		// cookie cannot be substituted by a tunnel access cookie.
		s.withSession(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			s.issueRenewal(w, r, origin)
		})).ServeHTTP(w, r)
	default:
		h.Set("Allow", "OPTIONS, POST")
		jsonError(w, http.StatusMethodNotAllowed, "Method not allowed.")
	}
}

func (s *Server) issueRenewal(w http.ResponseWriter, r *http.Request, origin string) {
	a := currentAuth(r)
	if a == nil {
		jsonError(w, http.StatusUnauthorized, "Your session has ended. Please sign in again.")
		return
	}
	t := s.renewalTunnel(origin)
	if t == nil || !s.cfg.UserAllowed(a.User.Email, a.User.Added, string(a.User.Role)) ||
		!s.mayOpen(r.Context(), t, t.Access(), a.User) {
		jsonError(w, http.StatusForbidden, "Access renewal is not available.")
		return
	}

	// Like regular navigation, an access cookie is short-lived. In the API
	// path, additionally bind the grant to the remaining validity of the
	// verified dashboard cookie (including DBSC-bound cookies). Delaying
	// exchange cannot prolong the authorization beyond issuance.
	exp := s.accessExpiry(a.Session)
	if a.Session.ExpiresAt.Before(exp) {
		exp = a.Session.ExpiresAt
	}
	if !s.now().Before(exp) {
		jsonError(w, http.StatusUnauthorized, "Your session has ended. Please sign in again.")
		return
	}
	grantExp := s.now().Add(handoffTTL)
	if exp.Before(grantExp) {
		grantExp = exp
	}
	name, _, _ := s.parseTunnelURL(origin)
	token := s.signer.signUntil(renewPurpose, renewalGrant{
		Host: name, SubdomainID: t.SubdomainID, SessionID: a.Session.ID,
		Nonce: randomString(16), ExpiresAt: exp.Unix(),
	}, grantExp)
	writeJSON(w, http.StatusOK, renewalToken{Token: token})
}

// handleRenewalExchange is same-origin only (no CORS headers). It consumes a
// one-use grant minted specifically for this tunnel, rechecks the current
// session and permission, and sets only the ordinary access cookie.
func (s *Server) handleRenewalExchange(w http.ResponseWriter, r *http.Request, name string) {
	renewHeaders(w)
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		jsonError(w, http.StatusMethodNotAllowed, "Method not allowed.")
		return
	}
	origin := s.cfg.TunnelURL(name)
	if len(r.Header.Values("Origin")) != 1 || r.Header.Get("Origin") != origin {
		jsonError(w, http.StatusForbidden, "Cross-origin request blocked.")
		return
	}
	t := s.renewalTunnel(origin)
	if t == nil {
		jsonError(w, http.StatusForbidden, "Access renewal is not available.")
		return
	}
	var body renewalToken
	if !renewJSON(w, r, &body) {
		return
	}
	var g renewalGrant
	if s.signer.verify(renewPurpose, body.Token, &g) != nil || g.Host != name || g.SubdomainID != t.SubdomainID ||
		!s.nonces.use(g.Nonce, s.now().Add(handoffTTL)) {
		jsonError(w, http.StatusBadRequest, "Invalid or expired renewal grant.")
		return
	}
	sess, user, err := s.store.SessionByID(r.Context(), g.SessionID)
	if err != nil || !s.now().Before(sess.ExpiresAt) {
		jsonError(w, http.StatusUnauthorized, "Your session has ended. Please sign in again.")
		return
	}
	if !s.cfg.UserAllowed(user.Email, user.Added, string(user.Role)) ||
		!s.mayOpen(r.Context(), t, t.Access(), user) {
		jsonError(w, http.StatusForbidden, "Access renewal is not available.")
		return
	}
	exp := s.accessExpiry(sess)
	for _, limit := range []time.Time{sess.ExpiresAt, time.Unix(g.ExpiresAt, 0)} {
		if limit.Before(exp) {
			exp = limit
		}
	}
	if !s.now().Before(exp) {
		jsonError(w, http.StatusUnauthorized, "Your session has ended. Please sign in again.")
		return
	}
	s.setAccessCookie(w, name, sess.ID, exp)
	w.WriteHeader(http.StatusNoContent)
}
