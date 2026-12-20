package web

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"sync"
	"time"

	passgate "github.com/jgermade/passgate/go"
)

const (
	maxCodeAttempts   = 5
	codesPerEmail     = 5 // per codeEmailWindow
	codeEmailWindow   = 15 * time.Minute
	codesPerIP        = 20 // per codeIPWindow
	codeIPWindow      = time.Hour
	emailSendDeadline = time.Minute
)

// emailFlow is kept in a signed cookie between asking for a code and
// entering it, pairing passgate's signed flow cookie with intergate's
// post-login redirect target.
type emailFlow struct {
	ID       string `json:"i,omitempty"`
	PGCookie string `json:"p,omitempty"`
	Email    string `json:"e"`
	Redirect string `json:"r,omitempty"`
}

type pendingCode struct {
	hash     [32]byte
	expires  time.Time
	attempts int
}

// codeStore keeps pending verification codes in memory for setup and relay
// email verification flows and rate-limits how many are sent.
type codeStore struct {
	mu      sync.Mutex
	pending map[string]*pendingCode
	byEmail *limiter
	byIP    *limiter
}

func newCodeStore() *codeStore {
	return &codeStore{
		pending: map[string]*pendingCode{},
		byEmail: newLimiter(codesPerEmail, codeEmailWindow),
		byIP:    newLimiter(codesPerIP, codeIPWindow),
	}
}

func hashCode(flowID, code string) [32]byte {
	return sha256.Sum256([]byte(flowID + ":" + code))
}

func (c *codeStore) add(flowID, code string, ttl time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := time.Now()
	for id, p := range c.pending {
		if now.After(p.expires) {
			delete(c.pending, id)
		}
	}
	c.pending[flowID] = &pendingCode{hash: hashCode(flowID, code), expires: now.Add(ttl)}
}

type codeResult int

const (
	codeOK codeResult = iota
	codeWrong
	codeExpired
)

// check verifies a code. A code is single use, and too many wrong guesses
// burn it.
func (c *codeStore) check(flowID, code string) codeResult {
	c.mu.Lock()
	defer c.mu.Unlock()
	p := c.pending[flowID]
	if p == nil || time.Now().After(p.expires) {
		delete(c.pending, flowID)
		return codeExpired
	}
	want := hashCode(flowID, code)
	if subtle.ConstantTimeCompare(p.hash[:], want[:]) == 1 {
		delete(c.pending, flowID)
		return codeOK
	}
	p.attempts++
	if p.attempts >= maxCodeAttempts {
		delete(c.pending, flowID)
		return codeExpired
	}
	return codeWrong
}

// limiter allows max events per key within a sliding window.
type limiter struct {
	mu     sync.Mutex
	max    int
	window time.Duration
	hits   map[string][]time.Time
}

func newLimiter(max int, window time.Duration) *limiter {
	return &limiter{max: max, window: window, hits: map[string][]time.Time{}}
}

func (l *limiter) allow(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	if len(l.hits) > 10000 {
		for k, hs := range l.hits {
			if len(hs) == 0 || now.Sub(hs[len(hs)-1]) > l.window {
				delete(l.hits, k)
			}
		}
	}
	hs := l.hits[key]
	for len(hs) > 0 && now.Sub(hs[0]) > l.window {
		hs = hs[1:]
	}
	if len(hs) >= l.max {
		l.hits[key] = hs
		return false
	}
	l.hits[key] = append(hs, now)
	return true
}

func sixDigits() string {
	n, err := rand.Int(rand.Reader, big.NewInt(1_000_000))
	if err != nil {
		panic(err)
	}
	return fmt.Sprintf("%06d", n.Int64())
}

// withEmail answers email sign-in calls with a 404 while no email
// delivery is set up.
func (s *Server) withEmail(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !s.settings.EmailEnabled() {
			jsonError(w, http.StatusNotFound, "Not found.")
			return
		}
		next(w, r)
	}
}

// handleEmailLogin delegates OTP issuance, rate limiting, and anti-enumeration
// to passgate.Service.
func (s *Server) handleEmailLogin(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Email    string `json:"email"`
		Redirect string `json:"rd"`
	}
	if !decode(w, r, &req) {
		return
	}
	email, pgCookie, err := s.pg.StartEmailLogin(r.Context(), req.Email, s.clientIP(r), r.Header.Get("Accept-Language"))
	if err != nil {
		switch {
		case errors.Is(err, passgate.ErrInvalidInput):
			jsonError(w, http.StatusBadRequest, "Enter a valid email address.")
		case errors.Is(err, passgate.ErrRateLimited):
			jsonError(w, http.StatusTooManyRequests, "Too many codes requested. Wait a few minutes and try again.")
		default:
			s.internalError(w, "start email login", err)
		}
		return
	}
	if !s.emailAllowed(r.Context(), email) {
		s.log.Info("sign-in code not sent: address may not sign in", "email", email, "ip", s.clientIP(r))
	}
	ttl := s.cfg.Auth.Email.CodeTTL
	flow := emailFlow{PGCookie: pgCookie, Email: email, Redirect: localPath(req.Redirect)}
	s.setCookie(w, s.cookies.emailLogin, s.signer.sign("email-login", flow, ttl), s.now().Add(ttl))
	writeJSON(w, http.StatusOK, map[string]string{"email": email})
}

// handleEmailCancel forgets the code this browser is waiting for, to ask
// for one at another address.
func (s *Server) handleEmailCancel(w http.ResponseWriter, r *http.Request) {
	s.clearCookie(w, s.cookies.emailLogin)
	w.WriteHeader(http.StatusNoContent)
}

// emailAllowed reports whether whoever proves they own email may sign in:
// the configuration allows it, or its account was added by an
// administrator or made one.
func (s *Server) emailAllowed(ctx context.Context, email string) bool {
	if u, err := s.store.UserByEmail(ctx, email); err == nil {
		return s.cfg.UserAllowed(u.Email, u.Added, string(u.Role))
	}
	return s.cfg.EmailAllowed(email)
}

func (s *Server) emailFlow(r *http.Request) (*emailFlow, bool) {
	c, err := r.Cookie(s.cookies.emailLogin)
	if err != nil {
		return nil, false
	}
	var f emailFlow
	if s.signer.verify("email-login", c.Value, &f) != nil {
		return nil, false
	}
	return &f, true
}

func (s *Server) handleCodeLogin(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Code string `json:"code"`
	}
	if !decode(w, r, &req) {
		return
	}
	f, ok := s.emailFlow(r)
	if !ok {
		writeJSON(w, http.StatusBadRequest, apiError{Error: "Your sign-in attempt expired. Ask for a new code.", Expired: true})
		return
	}
	var prevToken string
	if c, err := r.Cookie(s.cookies.session); err == nil {
		prevToken = c.Value
	}
	started, err := s.pg.FinishEmailLogin(r.Context(), f.PGCookie, req.Code, prevToken)
	if err != nil {
		switch {
		case errors.Is(err, passgate.ErrInvalidCode):
			jsonError(w, http.StatusUnauthorized, "That code is not right. Check the email and try again.")
		case errors.Is(err, passgate.ErrCodeExpired):
			s.clearCookie(w, s.cookies.emailLogin)
			writeJSON(w, http.StatusUnauthorized, apiError{Error: "That code has expired or was tried too many times. Ask for a new one.", Expired: true})
		case errors.Is(err, passgate.ErrForbidden):
			s.clearCookie(w, s.cookies.emailLogin)
			if u, uerr := s.store.UserByEmail(r.Context(), f.Email); uerr == nil && u.Disabled {
				jsonError(w, http.StatusForbidden, "Your account has been disabled by an administrator.")
			} else {
				jsonError(w, http.StatusForbidden, fmt.Sprintf("The account %s is not allowed to use this intergate.", f.Email))
			}
		default:
			s.internalError(w, "finish email login", err)
		}
		return
	}
	s.clearCookie(w, s.cookies.emailLogin)
	user, err := s.store.UserByID(r.Context(), started.User.ID)
	if err != nil {
		s.internalError(w, "load user", err)
		return
	}
	s.log.Info("signed in", "method", "email", "email", user.Email, "user_id", user.ID, "ip", s.clientIP(r))
	w.Header().Set("Secure-Session-Registration", started.DBSCRegistrationHeader)
	s.setCookie(w, s.cookies.session, started.CookieToken, started.Session.ExpiresAt)
	writeJSON(w, http.StatusOK, map[string]string{"redirect": s.afterLogin(r, user, f.Redirect)})
}
