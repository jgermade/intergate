package web

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/go-jose/go-jose/v4"

	"github.com/jgermade/intergate/internal/store"
)

const (
	dbscRegisterPath = "/auth/dbsc/register"
	dbscRefreshPath  = "/auth/dbsc/refresh"

	dbscChallengeTTL = 2 * time.Minute
	dbscClockSkew    = 5 * time.Minute
	// dbscMaxChallengeRetries bounds consecutive stale/expired-challenge
	// proofs signed by the valid device key before revoking the session.
	// Real browsers only need 1 retry after receiving a fresh 403 challenge.
	dbscMaxChallengeRetries = 3
)

// errDBSCChallenge is returned by verifyDBSCProof ONLY after the JWS
// signature has been cryptographically verified against the stored key,
// when the signed challenge (jti) is expired or already consumed.
var errDBSCChallenge = errors.New("invalid or expired challenge")

// dbscStore holds short-lived, single-use DBSC challenges in memory.
type dbscStore struct {
	mu           sync.Mutex
	challenges   map[string]dbscChallenge // nonce -> challenge
	byTarget     map[string]string        // "kind:target" -> active nonce
	staleRetries map[string]int           // dbscID -> consecutive stale-challenge attempts
}

type dbscChallenge struct {
	kind    string // "reg" or "ref"
	target  string // session ID (for reg) or DBSC ID (for ref)
	expires time.Time
}

func newDBSCStore() *dbscStore {
	return &dbscStore{
		challenges:   map[string]dbscChallenge{},
		byTarget:     map[string]string{},
		staleRetries: map[string]int{},
	}
}

// issue creates a fresh single-use challenge for (kind, target), replacing
// any unused previous challenge for the same pair.
func (d *dbscStore) issue(kind, target string, now time.Time) string {
	d.mu.Lock()
	defer d.mu.Unlock()
	if len(d.challenges) > 1024 {
		for nonce, ch := range d.challenges {
			if !now.Before(ch.expires) {
				delete(d.challenges, nonce)
				key := ch.kind + ":" + ch.target
				if d.byTarget[key] == nonce {
					delete(d.byTarget, key)
				}
			}
		}
	}
	key := kind + ":" + target
	if prev, ok := d.byTarget[key]; ok {
		delete(d.challenges, prev)
	}
	nonce := randomString(32)
	d.challenges[nonce] = dbscChallenge{kind: kind, target: target, expires: now.Add(dbscChallengeTTL)}
	d.byTarget[key] = nonce
	return nonce
}

// consume verifies that nonce is a live, single-use challenge for (kind, target)
// and burns it immediately so it can never be replayed.
func (d *dbscStore) consume(kind, target, nonce string, now time.Time) bool {
	if nonce == "" {
		return false
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	ch, ok := d.challenges[nonce]
	if !ok {
		return false
	}
	// Burn regardless of expiry or mismatch so the nonce is single-use.
	delete(d.challenges, nonce)
	key := ch.kind + ":" + ch.target
	if d.byTarget[key] == nonce {
		delete(d.byTarget, key)
	}
	if ch.kind == kind && ch.target == target && now.Before(ch.expires) {
		if kind == "ref" {
			delete(d.staleRetries, target)
		}
		return true
	}
	return false
}

// recordStaleChallenge tracks consecutive stale-challenge proofs for dbscID.
func (d *dbscStore) recordStaleChallenge(dbscID string) int {
	d.mu.Lock()
	defer d.mu.Unlock()
	if len(d.staleRetries) > 2048 {
		clear(d.staleRetries)
	}
	d.staleRetries[dbscID]++
	return d.staleRetries[dbscID]
}

// revoke forgets any pending challenges for the given session/DBSC target.
func (d *dbscStore) revoke(kind, target string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	key := kind + ":" + target
	if nonce, ok := d.byTarget[key]; ok {
		delete(d.challenges, nonce)
		delete(d.byTarget, key)
	}
	if kind == "ref" {
		delete(d.staleRetries, target)
	}
}

type dbscClaims struct {
	JTI string `json:"jti"`
	IAT *int64 `json:"iat,omitempty"`
}

type dbscScopeRule struct {
	Type   string `json:"type"`
	Domain string `json:"domain"`
	Path   string `json:"path"`
}

type dbscScope struct {
	Origin             string          `json:"origin"`
	IncludeSite        bool            `json:"include_site"`
	ScopeSpecification []dbscScopeRule `json:"scope_specification"`
}

type dbscCredential struct {
	Type       string `json:"type"`
	Name       string `json:"name"`
	Attributes string `json:"attributes"`
}

type dbscInstructions struct {
	SessionIdentifier        string           `json:"session_identifier,omitempty"`
	RefreshURL               string           `json:"refresh_url,omitempty"`
	Scope                    *dbscScope       `json:"scope,omitempty"`
	Credentials              []dbscCredential `json:"credentials,omitempty"`
	AllowedRefreshInitiators []string         `json:"allowed_refresh_initiators,omitempty"`
	Continue                 *bool            `json:"continue,omitempty"`
}

func (s *Server) dbscRegistrationHeader(sess *store.Session) string {
	challenge := s.dbsc.issue("reg", sess.ID, s.now())
	return fmt.Sprintf("(ES256 RS256);path=%q;challenge=%q", dbscRegisterPath, challenge)
}

func (s *Server) dbscCookieAttributes() string {
	if s.cfg.Secure() {
		return "HttpOnly; Secure; SameSite=Lax; Path=/"
	}
	return "HttpOnly; SameSite=Lax; Path=/"
}

func (s *Server) dbscSessionInstructions(sess *store.Session) dbscInstructions {
	// include_site is false so the dashboard session cookie is strictly
	// scoped to the dashboard origin and never sent to tunnel subdomains.
	// allowed_refresh_initiators permits redirects from this intergate's
	// tunnel subdomains (*.<domain>) back to /tunnel-auth to trigger a
	// seamless DBSC refresh without opening a timing oracle to third parties.
	return dbscInstructions{
		SessionIdentifier: sess.DBSCID,
		RefreshURL:        dbscRefreshPath,
		Scope: &dbscScope{
			Origin:             s.cfg.DashboardURL(""),
			IncludeSite:        false,
			ScopeSpecification: []dbscScopeRule{},
		},
		Credentials: []dbscCredential{{
			Type:       "cookie",
			Name:       s.cookies.session,
			Attributes: s.dbscCookieAttributes(),
		}},
		AllowedRefreshInitiators: []string{"*." + s.cfg.Domain()},
	}
}

func writeDBSCTerminate(w http.ResponseWriter, status int) {
	cont := false
	w.Header().Set("Cross-Origin-Resource-Policy", "same-origin")
	writeJSON(w, status, dbscInstructions{Continue: &cont})
}

// unquoteSFString parses an RFC 9651 structured-field string ("...") and
// also accepts an unquoted value, matching both the W3C DBSC spec and
// Chromium's unquoted header emission.
func unquoteSFString(v string) string {
	v = strings.TrimSpace(v)
	if len(v) >= 2 && v[0] == '"' && v[len(v)-1] == '"' {
		var b strings.Builder
		b.Grow(len(v) - 2)
		for i := 1; i < len(v)-1; i++ {
			if v[i] == '\\' && i+1 < len(v)-1 {
				i++
			}
			b.WriteByte(v[i])
		}
		return b.String()
	}
	return v
}

func validateDBSCKey(alg string, jwk *jose.JSONWebKey) error {
	if jwk == nil || !jwk.Valid() || !jwk.IsPublic() {
		return errors.New("invalid public key")
	}
	switch alg {
	case string(jose.ES256):
		pub, ok := jwk.Key.(*ecdsa.PublicKey)
		if !ok || pub.Curve != elliptic.P256() {
			return errors.New("ES256 requires a P-256 public key")
		}
	case string(jose.RS256):
		pub, ok := jwk.Key.(*rsa.PublicKey)
		if !ok || pub.N.BitLen() < 2048 {
			return errors.New("RS256 requires an RSA key of at least 2048 bits")
		}
	default:
		return errors.New("unsupported algorithm")
	}
	return nil
}

// verifyDBSCProof parses and verifies a DBSC JWS proof. For registration
// (storedKey == nil), the JWK must be embedded in the header; for refresh
// (storedKey != nil), an embedded JWK is rejected and storedKey is used.
func (s *Server) verifyDBSCProof(raw, kind, target string, storedKey []byte, storedAlg string) (alg string, pubJWK []byte, err error) {
	token := unquoteSFString(raw)
	if token == "" {
		return "", nil, errors.New("missing proof")
	}
	sig, err := jose.ParseSigned(token, []jose.SignatureAlgorithm{jose.ES256, jose.RS256})
	if err != nil || len(sig.Signatures) != 1 {
		return "", nil, errors.New("malformed proof")
	}
	hdr := sig.Signatures[0].Header
	typ, _ := hdr.ExtraHeaders[jose.HeaderType].(string)
	if !strings.EqualFold(typ, "dbsc+jwt") {
		return "", nil, errors.New("unexpected jwt typ")
	}

	var verifyKey *jose.JSONWebKey
	if len(storedKey) == 0 {
		// Registration: proof must carry the freshly generated public key.
		if err := validateDBSCKey(hdr.Algorithm, hdr.JSONWebKey); err != nil {
			return "", nil, err
		}
		pub := hdr.JSONWebKey.Public()
		verifyKey = &pub
	} else {
		// Refresh: proof must NOT carry a jwk, and must match the stored key.
		if hdr.JSONWebKey != nil {
			return "", nil, errors.New("unexpected jwk in refresh proof")
		}
		if storedAlg != "" && hdr.Algorithm != storedAlg {
			return "", nil, errors.New("algorithm mismatch")
		}
		var pub jose.JSONWebKey
		if err := json.Unmarshal(storedKey, &pub); err != nil {
			return "", nil, err
		}
		if err := validateDBSCKey(hdr.Algorithm, &pub); err != nil {
			return "", nil, err
		}
		verifyKey = &pub
	}

	payload, err := sig.Verify(verifyKey)
	if err != nil {
		return "", nil, errors.New("invalid signature")
	}
	var claims dbscClaims
	if err := json.Unmarshal(payload, &claims); err != nil {
		return "", nil, errors.New("invalid claims")
	}
	now := s.now()
	if claims.IAT != nil {
		iat := time.Unix(*claims.IAT, 0)
		if iat.After(now.Add(dbscClockSkew)) || iat.Before(now.Add(-dbscClockSkew)) {
			return "", nil, errors.New("iat out of range")
		}
	}
	if !s.dbsc.consume(kind, target, claims.JTI, now) {
		return "", nil, errDBSCChallenge
	}
	if len(storedKey) == 0 {
		pubJWK, err = json.Marshal(verifyKey)
		if err != nil {
			return "", nil, err
		}
	}
	return hdr.Algorithm, pubJWK, nil
}

// handleDBSCRegister binds a browser-generated public key to the active
// dashboard session and returns the DBSC session instructions.
func (s *Server) handleDBSCRegister(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cross-Origin-Resource-Policy", "same-origin")
	a := currentAuth(r)
	if a == nil {
		writeDBSCTerminate(w, http.StatusUnauthorized)
		return
	}
	alg, pubJWK, err := s.verifyDBSCProof(r.Header.Get("Secure-Session-Response"), "reg", a.Session.ID, nil, "")
	if err != nil {
		s.log.Warn("dbsc registration failed; revoking session", "user_id", a.User.ID, "ip", s.clientIP(r), "err", err)
		s.revokeSession(r.Context(), a.Session)
		s.clearCookie(w, s.cookies.session)
		writeDBSCTerminate(w, http.StatusUnauthorized)
		return
	}
	token, sess, err := s.store.BindSessionDBSC(
		r.Context(), a.Session.ID, alg, pubJWK,
		s.cfg.Auth.EffectiveSessionCookieTTL(),
		s.cfg.Auth.EffectiveSessionIdleTTL(),
	)
	if err != nil {
		s.log.Warn("dbsc bind failed; revoking session", "user_id", a.User.ID, "err", err)
		s.revokeSession(r.Context(), a.Session)
		s.clearCookie(w, s.cookies.session)
		writeDBSCTerminate(w, http.StatusUnauthorized)
		return
	}
	s.log.Info("dbsc session bound", "user_id", a.User.ID, "alg", alg, "ip", s.clientIP(r))
	s.setCookie(w, s.cookies.session, token, sess.ExpiresAt)
	writeJSON(w, http.StatusOK, s.dbscSessionInstructions(sess))
}

func (s *Server) writeDBSCChallenge(w http.ResponseWriter, dbscID string) {
	challenge := s.dbsc.issue("ref", dbscID, s.now())
	w.Header().Set("Secure-Session-Challenge", fmt.Sprintf("%q;id=%q", challenge, dbscID))
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusForbidden)
}

// handleDBSCRefresh issues a single-use challenge (403 + Secure-Session-Challenge)
// or verifies the signed proof and rotates the short-lived session cookie.
// Per W3C DBSC §8.8, 403 is reserved for challenge issuance/retry while 401
// terminates the browser's bound session. If cryptographic verification fails
// (or stale challenges are replayed repeatedly), the session and its bound
// key are revoked immediately.
func (s *Server) handleDBSCRefresh(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cross-Origin-Resource-Policy", "same-origin")
	dbscID := unquoteSFString(r.Header.Get("Sec-Secure-Session-Id"))
	if dbscID == "" {
		writeDBSCTerminate(w, http.StatusUnauthorized)
		return
	}
	sess, user, err := s.store.SessionByDBSCID(r.Context(), dbscID)
	if err != nil || !s.cfg.UserAllowed(user.Email, user.Added, string(user.Role)) {
		s.dbsc.revoke("ref", dbscID)
		s.clearCookie(w, s.cookies.session)
		writeDBSCTerminate(w, http.StatusUnauthorized)
		return
	}

	proof := r.Header.Get("Secure-Session-Response")
	if strings.TrimSpace(proof) == "" {
		// Step 1 of refresh: issue a fresh, single-use, expiring challenge.
		s.writeDBSCChallenge(w, sess.DBSCID)
		return
	}

	// Step 2 of refresh: verify the signed proof against the stored key.
	if _, _, err := s.verifyDBSCProof(proof, "ref", sess.DBSCID, sess.DBSCPublicKey, sess.DBSCAlg); err != nil {
		if errors.Is(err, errDBSCChallenge) {
			// The signature matched the bound device key, but the signed
			// challenge was expired or already consumed (browsers cache the
			// previous challenge across refreshes per W3C DBSC §8.7). Refuse
			// to refresh and issue a fresh challenge unless retries exceed
			// the bound.
			if s.dbsc.recordStaleChallenge(sess.DBSCID) > dbscMaxChallengeRetries {
				s.log.Warn("dbsc refresh repeated stale challenges; revoking session", "user_id", user.ID, "ip", s.clientIP(r))
				s.revokeSession(r.Context(), sess)
				s.clearCookie(w, s.cookies.session)
				writeDBSCTerminate(w, http.StatusUnauthorized)
				return
			}
			s.writeDBSCChallenge(w, sess.DBSCID)
			return
		}
		s.log.Warn("dbsc refresh verification failed; revoking session", "user_id", user.ID, "ip", s.clientIP(r), "err", err)
		s.revokeSession(r.Context(), sess)
		s.clearCookie(w, s.cookies.session)
		writeDBSCTerminate(w, http.StatusUnauthorized)
		return
	}

	token, refreshed, err := s.store.RefreshSessionDBSC(
		r.Context(), sess.ID,
		s.cfg.Auth.EffectiveSessionCookieTTL(),
		s.cfg.Auth.EffectiveSessionIdleTTL(),
	)
	if err != nil {
		s.revokeSession(r.Context(), sess)
		s.clearCookie(w, s.cookies.session)
		writeDBSCTerminate(w, http.StatusUnauthorized)
		return
	}
	s.setCookie(w, s.cookies.session, token, refreshed.ExpiresAt)
	writeJSON(w, http.StatusOK, s.dbscSessionInstructions(refreshed))
}
