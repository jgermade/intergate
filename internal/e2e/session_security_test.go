package e2e

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"

	"github.com/jgermade/intergate/internal/store"
)

func sendWithHeaders(t *testing.T, c *http.Client, method, path string, body any, csrf string, extra map[string]string) (*http.Response, string) {
	t.Helper()
	var data []byte
	switch b := body.(type) {
	case nil:
	case []byte:
		data = b
	default:
		var err error
		if data, err = json.Marshal(b); err != nil {
			t.Fatal(err)
		}
	}
	req, _ := http.NewRequest(method, "http://"+domain+path, bytes.NewReader(data))
	if data != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Origin", "http://"+domain)
	if csrf != "" {
		req.Header.Set("X-CSRF-Token", csrf)
	}
	for k, v := range extra {
		req.Header.Set(k, v)
	}
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	return resp, readBody(t, resp)
}

func (a *softAuthenticator) getWithFlags(t *testing.T, options []byte, origin string, flags byte) []byte {
	t.Helper()
	var opts struct {
		PublicKey struct {
			Challenge string `json:"challenge"`
		} `json:"publicKey"`
	}
	if err := json.Unmarshal(options, &opts); err != nil {
		t.Fatalf("assertion options: %v\n%s", err, options)
	}
	cd := clientData("webauthn.get", opts.PublicKey.Challenge, origin)
	ad := a.authData(flags, nil)
	hash := sha256.Sum256(cd)
	digest := sha256.Sum256(append(append([]byte{}, ad...), hash[:]...))
	sig, err := ecdsa.SignASN1(rand.Reader, a.key, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	out, _ := json.Marshal(map[string]any{
		"id":    b64.EncodeToString(a.credID),
		"rawId": b64.EncodeToString(a.credID),
		"type":  "public-key",
		"response": map[string]any{
			"clientDataJSON":    b64.EncodeToString(cd),
			"authenticatorData": b64.EncodeToString(ad),
			"signature":         b64.EncodeToString(sig),
			"userHandle":        b64.EncodeToString(a.userHandle),
		},
		"clientExtensionResults": map[string]any{},
	})
	return out
}

// stepUp completes a passkey step-up ceremony on browser c and returns the
// single-use X-Step-Up-Token and the rotated CSRF token.
func (h *harness) stepUp(c *http.Client, a *softAuthenticator) (stepUpToken, csrf string) {
	h.t.Helper()
	_, b := page(h.t, c, "/")
	resp, opts := postJSON(h.t, c, "/api/auth/step-up/options", nil, b.CSRF)
	if resp.StatusCode != http.StatusOK {
		h.t.Fatalf("step-up options: %d %s", resp.StatusCode, opts)
	}
	resp, body := postJSON(h.t, c, "/api/auth/step-up", a.get(h.t, opts, "http://"+domain), b.CSRF)
	if resp.StatusCode != http.StatusOK {
		h.t.Fatalf("step-up verify: %d %s", resp.StatusCode, body)
	}
	out := decode[struct {
		Token string `json:"step_up_token"`
		CSRF  string `json:"csrf"`
	}](h.t, string(body))
	if out.Token == "" || out.CSRF == "" {
		h.t.Fatalf("step-up missing token or csrf: %s", body)
	}
	return out.Token, out.CSRF
}

// dbscDevice simulates a browser's hardware-backed DBSC key pair.
type dbscDevice struct {
	alg jose.SignatureAlgorithm
	key any // *ecdsa.PrivateKey or *rsa.PrivateKey
}

func newDBSCES256(t *testing.T) *dbscDevice {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return &dbscDevice{alg: jose.ES256, key: k}
}

func newDBSCRS256(t *testing.T) *dbscDevice {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	return &dbscDevice{alg: jose.RS256, key: k}
}

func (d *dbscDevice) signProof(t *testing.T, challenge string, includeJWK bool, now time.Time) string {
	t.Helper()
	opts := (&jose.SignerOptions{}).WithType("dbsc+jwt")
	opts.EmbedJWK = includeJWK
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: d.alg, Key: d.key}, opts)
	if err != nil {
		t.Fatal(err)
	}
	payload, _ := json.Marshal(map[string]any{
		"jti": challenge,
		"iat": now.Unix(),
	})
	jws, err := signer.Sign(payload)
	if err != nil {
		t.Fatal(err)
	}
	compact, err := jws.CompactSerialize()
	if err != nil {
		t.Fatal(err)
	}
	return compact
}

var (
	reDBSCReg       = regexp.MustCompile(`path="([^"]+)".*challenge="([^"]+)"`)
	reDBSCChallenge = regexp.MustCompile(`"([^"]+)";\s*id="([^"]+)"`)
)

func parseRegistrationHeader(t *testing.T, hdr string) (path, challenge string) {
	t.Helper()
	m := reDBSCReg.FindStringSubmatch(hdr)
	if m == nil {
		t.Fatalf("unexpected Secure-Session-Registration header: %q", hdr)
	}
	return m[1], m[2]
}

func parseChallengeHeader(t *testing.T, hdr string) (challenge, id string) {
	t.Helper()
	m := reDBSCChallenge.FindStringSubmatch(hdr)
	if m == nil {
		t.Fatalf("unexpected Secure-Session-Challenge header: %q", hdr)
	}
	return m[1], m[2]
}

type testClock struct {
	mu  sync.Mutex
	now time.Time
}

func newTestClock() *testClock { return &testClock{now: time.Now().Truncate(time.Second)} }

func (c *testClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *testClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

func sessionCookie(c *http.Client) *http.Cookie {
	u, _ := url.Parse("http://" + domain + "/")
	for _, ck := range c.Jar.Cookies(u) {
		if ck.Name == "intergate" || ck.Name == "__Host-intergate" {
			return ck
		}
	}
	return nil
}

// loginWithHeader signs in via email code and returns the login response
// (which carries Secure-Session-Registration and Set-Cookie).
func (h *harness) loginEmailRaw(c *http.Client, email string) *http.Response {
	h.t.Helper()
	resp, body := send(h.t, c, "POST", "/api/login/email", map[string]string{"email": email, "rd": "/"}, "")
	if resp.StatusCode != http.StatusOK {
		h.t.Fatalf("email login start: %d %s", resp.StatusCode, body)
	}
	code := h.mail.code(h.t, email)
	resp, body = send(h.t, c, "POST", "/api/login/code", map[string]string{"code": code}, "")
	if resp.StatusCode != http.StatusOK {
		h.t.Fatalf("email login code: %d %s", resp.StatusCode, body)
	}
	return resp
}

func (h *harness) dbscRegister(c *http.Client, dev *dbscDevice, regHeader string, now time.Time) (dbscID string, resp *http.Response, body string) {
	h.t.Helper()
	path, challenge := parseRegistrationHeader(h.t, regHeader)
	proof := dev.signProof(h.t, challenge, true, now)
	req, _ := http.NewRequest("POST", "http://"+domain+path, nil)
	req.Header.Set("Secure-Session-Response", proof)
	resp, err := c.Do(req)
	if err != nil {
		h.t.Fatal(err)
	}
	body = readBody(h.t, resp)
	if resp.StatusCode == http.StatusOK {
		var inst struct {
			SessionIdentifier string `json:"session_identifier"`
			RefreshURL        string `json:"refresh_url"`
			Scope             struct {
				Origin      string `json:"origin"`
				IncludeSite bool   `json:"include_site"`
			} `json:"scope"`
			Credentials []struct {
				Type string `json:"type"`
				Name string `json:"name"`
			} `json:"credentials"`
			AllowedRefreshInitiators []string `json:"allowed_refresh_initiators"`
		}
		if err := json.Unmarshal([]byte(body), &inst); err != nil {
			h.t.Fatalf("decode instructions: %v\n%s", err, body)
		}
		if inst.SessionIdentifier == "" || inst.RefreshURL != "/auth/dbsc/refresh" || inst.Scope.IncludeSite ||
			len(inst.Credentials) != 1 || inst.Credentials[0].Name != "intergate" ||
			len(inst.AllowedRefreshInitiators) != 1 || inst.AllowedRefreshInitiators[0] != "*."+domain {
			h.t.Fatalf("unexpected DBSC instructions: %s", body)
		}
		dbscID = inst.SessionIdentifier
	}
	return dbscID, resp, body
}

func (h *harness) dbscChallenge(c *http.Client, dbscID string) (challenge string, resp *http.Response, body string) {
	h.t.Helper()
	req, _ := http.NewRequest("POST", "http://"+domain+"/auth/dbsc/refresh", nil)
	req.Header.Set("Sec-Secure-Session-Id", dbscID)
	resp, err := c.Do(req)
	if err != nil {
		h.t.Fatal(err)
	}
	body = readBody(h.t, resp)
	if ch := resp.Header.Get("Secure-Session-Challenge"); ch != "" {
		challenge, _ = parseChallengeHeader(h.t, ch)
	}
	return challenge, resp, body
}

func (h *harness) dbscRefreshWithProof(c *http.Client, dbscID, proof string) (*http.Response, string) {
	h.t.Helper()
	req, _ := http.NewRequest("POST", "http://"+domain+"/auth/dbsc/refresh", nil)
	req.Header.Set("Sec-Secure-Session-Id", `"`+dbscID+`"`)
	req.Header.Set("Secure-Session-Response", `"`+proof+`"`)
	resp, err := c.Do(req)
	if err != nil {
		h.t.Fatal(err)
	}
	return resp, readBody(h.t, resp)
}

func TestDBSCLifecycleAndRefresh(t *testing.T) {
	h := newHarness(t)
	clk := newTestClock()
	h.srv.SetClock(clk.Now)

	for _, tc := range []struct {
		name string
		dev  func(*testing.T) *dbscDevice
	}{
		{"ES256", newDBSCES256},
		{"RS256", newDBSCRS256},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := h.browser(true)
			loginResp := h.loginEmailRaw(b, "alice@example.com")
			preBindToken := sessionCookie(b).Value

			// Login sets a short-lived cookie with Max-Age <= 600s and advertises DBSC.
			var foundCookie *http.Cookie
			for _, ck := range loginResp.Cookies() {
				if ck.Name == "intergate" {
					foundCookie = ck
				}
			}
			if foundCookie == nil || foundCookie.MaxAge <= 0 || foundCookie.MaxAge > 600 || !foundCookie.HttpOnly {
				t.Fatalf("login session cookie = %+v, want short HttpOnly cookie with Max-Age <= 600", foundCookie)
			}
			regHdr := loginResp.Header.Get("Secure-Session-Registration")
			if regHdr == "" {
				t.Fatal("missing Secure-Session-Registration header on login")
			}

			dev := tc.dev(t)
			dbscID, resp, body := h.dbscRegister(b, dev, regHdr, clk.Now())
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("dbsc register: %d %s", resp.StatusCode, body)
			}

			// A concurrent in-flight SPA request carrying the pre-bind cookie
			// succeeds during the brief overlap window and does NOT clear the
			// freshly rotated DBSC cookie.
			inFlight := h.browser(true)
			u, _ := url.Parse("http://" + domain + "/")
			inFlight.Jar.SetCookies(u, []*http.Cookie{{Name: "intergate", Value: preBindToken}})
			if resp, body := send(t, inFlight, "GET", "/api/account", nil, ""); resp.StatusCode != http.StatusOK {
				t.Fatalf("in-flight pre-bind request failed: %d %s", resp.StatusCode, body)
			} else {
				for _, ck := range resp.Cookies() {
					if ck.Name == "intergate" && ck.MaxAge < 0 {
						t.Fatalf("in-flight pre-bind request cleared session cookie")
					}
				}
			}

			// Active requests on a DBSC-bound session do NOT slide the short cookie.
			clk.Advance(7 * time.Minute)
			if resp, _ := send(t, b, "GET", "/api/account", nil, ""); resp.StatusCode != http.StatusOK {
				t.Fatalf("bound session failed before 10m: %d", resp.StatusCode)
			} else {
				for _, ck := range resp.Cookies() {
					if ck.Name == "intergate" {
						t.Fatalf("DBSC-bound session slid cookie on regular GET: %+v", ck)
					}
				}
			}
			// Advance past the 10-minute short cookie lifetime (7m + 4m = 11m).
			clk.Advance(4 * time.Minute)
			if resp, _ := send(t, b, "GET", "/api/account", nil, ""); resp.StatusCode != http.StatusUnauthorized {
				t.Fatalf("expired short cookie accepted: %d", resp.StatusCode)
			}

			// Step 1 of refresh: browser requests challenge -> 403 + Secure-Session-Challenge.
			challenge, resp, body := h.dbscChallenge(b, dbscID)
			if resp.StatusCode != http.StatusForbidden || challenge == "" {
				t.Fatalf("dbsc challenge: %d hdr=%q body=%s", resp.StatusCode, resp.Header.Get("Secure-Session-Challenge"), body)
			}

			// Step 2 of refresh: sign challenge with device key -> 200 + fresh short cookie.
			proof := dev.signProof(t, challenge, false, clk.Now())
			resp, body = h.dbscRefreshWithProof(b, dbscID, proof)
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("dbsc refresh: %d %s", resp.StatusCode, body)
			}

			// Dashboard works again with the refreshed short cookie.
			if resp, body := send(t, b, "GET", "/api/account", nil, ""); resp.StatusCode != http.StatusOK {
				t.Fatalf("after dbsc refresh: %d %s", resp.StatusCode, body)
			}

			// Proactive refresh at t=8m: Chrome caches the previous challenge
			// per W3C DBSC §8.7 and presents it first; server rejects it with
			// 403 + fresh challenge (no cookie issued), then accepts the proof
			// signed over the fresh challenge while keeping the pre-refresh
			// cookie alive for in-flight SPA calls during the 30s grace window.
			preRefreshToken := sessionCookie(b).Value
			clk.Advance(8 * time.Minute)
			staleProof := dev.signProof(t, challenge, false, clk.Now())
			resp, body = h.dbscRefreshWithProof(b, dbscID, staleProof)
			freshChallenge := ""
			if ch := resp.Header.Get("Secure-Session-Challenge"); ch != "" {
				freshChallenge, _ = parseChallengeHeader(t, ch)
			}
			if resp.StatusCode != http.StatusForbidden || freshChallenge == "" || len(resp.Cookies()) > 0 {
				t.Fatalf("stale cached challenge: status=%d ch=%q cookies=%v body=%s", resp.StatusCode, freshChallenge, resp.Cookies(), body)
			}
			resp, body = h.dbscRefreshWithProof(b, dbscID, dev.signProof(t, freshChallenge, false, clk.Now()))
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("2nd dbsc refresh after fresh challenge: %d %s", resp.StatusCode, body)
			}
			inFlight2 := h.browser(true)
			inFlight2.Jar.SetCookies(u, []*http.Cookie{{Name: "intergate", Value: preRefreshToken}})
			if resp, body := send(t, inFlight2, "GET", "/api/account", nil, ""); resp.StatusCode != http.StatusOK {
				t.Fatalf("in-flight pre-refresh request failed: %d %s", resp.StatusCode, body)
			}
		})
	}
}

func TestDBSCStolenCookieCannotRefreshAndRevokesSession(t *testing.T) {
	h := newHarness(t)
	clk := newTestClock()
	h.srv.SetClock(clk.Now)

	victim := h.browser(true)
	loginResp := h.loginEmailRaw(victim, "alice@example.com")
	victimDev := newDBSCES256(t)
	dbscID, resp, body := h.dbscRegister(victim, victimDev, loginResp.Header.Get("Secure-Session-Registration"), clk.Now())
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("dbsc register: %d %s", resp.StatusCode, body)
	}

	// Attacker steals the session cookie onto another machine (no private key).
	stolen := sessionCookie(victim)
	if stolen == nil {
		t.Fatal("missing session cookie")
	}
	attacker := h.browser(true)
	u, _ := url.Parse("http://" + domain + "/")
	attacker.Jar.SetCookies(u, []*http.Cookie{{Name: stolen.Name, Value: stolen.Value}})

	// After the 10-minute cookie window, the stolen cookie stops working.
	clk.Advance(11 * time.Minute)
	if resp, _ := send(t, attacker, "GET", "/api/account", nil, ""); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("stolen expired cookie still worked: %d", resp.StatusCode)
	}

	// Attacker obtains a refresh challenge and tries to sign it with a different key.
	challenge, resp, _ := h.dbscChallenge(attacker, dbscID)
	if resp.StatusCode != http.StatusForbidden || challenge == "" {
		t.Fatalf("challenge failed: %d", resp.StatusCode)
	}
	attackerDev := newDBSCES256(t)
	badProof := attackerDev.signProof(t, challenge, false, clk.Now())
	resp, body = h.dbscRefreshWithProof(attacker, dbscID, badProof)
	if resp.StatusCode != http.StatusUnauthorized || !strings.Contains(body, `"continue":false`) {
		t.Fatalf("bad key refresh: %d %s", resp.StatusCode, body)
	}

	// The failed proof revoked the session and deleted its public key, so even
	// the legitimate device can no longer obtain a challenge or refresh it.
	if _, _, err := h.store.SessionByDBSCID(t.Context(), dbscID); err == nil {
		t.Fatal("session and DBSC key survived failed proof verification")
	}
	ch2, resp, body := h.dbscChallenge(victim, dbscID)
	if resp.StatusCode != http.StatusUnauthorized || ch2 != "" || !strings.Contains(body, `"continue":false`) {
		t.Fatalf("revoked session still issued challenge: %d ch=%q body=%s", resp.StatusCode, ch2, body)
	}
}

func TestDBSCChallengeReplayAndExpiryRejected(t *testing.T) {
	h := newHarness(t)
	clk := newTestClock()
	h.srv.SetClock(clk.Now)

	// Case 1: Expired challenge is rejected (no cookie issued); signing the
	// replacement challenge succeeds with the real key, while repeated expired
	// attempts revoke the session.
	b1 := h.browser(true)
	dev1 := newDBSCES256(t)
	login1 := h.loginEmailRaw(b1, "alice@example.com")
	dbscID1, resp, _ := h.dbscRegister(b1, dev1, login1.Header.Get("Secure-Session-Registration"), clk.Now())
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("register 1: %d", resp.StatusCode)
	}
	ch1, _, _ := h.dbscChallenge(b1, dbscID1)
	clk.Advance(3 * time.Minute) // > 2m dbscChallengeTTL
	for attempt := 1; attempt <= 3; attempt++ {
		resp, body := h.dbscRefreshWithProof(b1, dbscID1, dev1.signProof(t, ch1, false, clk.Now()))
		if resp.StatusCode != http.StatusForbidden || len(resp.Cookies()) > 0 || resp.Header.Get("Secure-Session-Challenge") == "" {
			t.Fatalf("expired challenge attempt %d: status=%d cookies=%v ch=%q body=%s", attempt, resp.StatusCode, resp.Cookies(), resp.Header.Get("Secure-Session-Challenge"), body)
		}
	}
	// Exceeding the stale-challenge retry bound revokes the session.
	resp, body := h.dbscRefreshWithProof(b1, dbscID1, dev1.signProof(t, ch1, false, clk.Now()))
	if resp.StatusCode != http.StatusUnauthorized || !strings.Contains(body, `"continue":false`) {
		t.Fatalf("repeated expired challenges not revoked: %d %s", resp.StatusCode, body)
	}
	if _, _, err := h.store.SessionByDBSCID(t.Context(), dbscID1); err == nil {
		t.Fatal("session not revoked after repeated expired challenges")
	}

	// Case 2: Reused challenge is rejected (no cookie issued) and repeated
	// replays revoke the session.
	b2 := h.browser(true)
	dev2 := newDBSCES256(t)
	login2 := h.loginEmailRaw(b2, "alice@example.com")
	dbscID2, resp, _ := h.dbscRegister(b2, dev2, login2.Header.Get("Secure-Session-Registration"), clk.Now())
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("register 2: %d", resp.StatusCode)
	}
	ch2, _, _ := h.dbscChallenge(b2, dbscID2)
	proof2 := dev2.signProof(t, ch2, false, clk.Now())
	if resp, body := h.dbscRefreshWithProof(b2, dbscID2, proof2); resp.StatusCode != http.StatusOK {
		t.Fatalf("first refresh failed: %d %s", resp.StatusCode, body)
	}
	// Replay the exact same proof / challenge: always rejected (no cookie).
	for attempt := 1; attempt <= 3; attempt++ {
		resp, body = h.dbscRefreshWithProof(b2, dbscID2, proof2)
		if resp.StatusCode != http.StatusForbidden || len(resp.Cookies()) > 0 {
			t.Fatalf("replayed challenge attempt %d accepted: %d cookies=%v %s", attempt, resp.StatusCode, resp.Cookies(), body)
		}
	}
	resp, body = h.dbscRefreshWithProof(b2, dbscID2, proof2)
	if resp.StatusCode != http.StatusUnauthorized || !strings.Contains(body, `"continue":false`) {
		t.Fatalf("repeated replayed challenge not revoked: %d %s", resp.StatusCode, body)
	}
	if _, _, err := h.store.SessionByDBSCID(t.Context(), dbscID2); err == nil {
		t.Fatal("session not revoked after repeated replayed challenge")
	}

	// Case 3: Refresh proof containing an embedded jwk is immediately rejected and revokes the session.
	b3 := h.browser(true)
	dev3 := newDBSCES256(t)
	login3 := h.loginEmailRaw(b3, "alice@example.com")
	dbscID3, resp, _ := h.dbscRegister(b3, dev3, login3.Header.Get("Secure-Session-Registration"), clk.Now())
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("register 3: %d", resp.StatusCode)
	}
	ch3, _, _ := h.dbscChallenge(b3, dbscID3)
	resp, body = h.dbscRefreshWithProof(b3, dbscID3, dev3.signProof(t, ch3, true, clk.Now()))
	if resp.StatusCode != http.StatusUnauthorized || !strings.Contains(body, `"continue":false`) {
		t.Fatalf("refresh with embedded jwk accepted: %d %s", resp.StatusCode, body)
	}
	if _, _, err := h.store.SessionByDBSCID(t.Context(), dbscID3); err == nil {
		t.Fatal("session not revoked after embedded jwk on refresh")
	}
}

func TestNonDBSCSessionAndAbsoluteIdleExpiration(t *testing.T) {
	h := newHarness(t)
	clk := newTestClock()
	h.srv.SetClock(clk.Now)

	// Idle browser without DBSC ignores Secure-Session-Registration and expires
	// after the short cookie TTL (10m) of inactivity.
	idlePlain := h.browser(true)
	h.loginEmailRaw(idlePlain, "alice@example.com")
	if resp, _ := send(t, idlePlain, "GET", "/api/account", nil, ""); resp.StatusCode != http.StatusOK {
		t.Fatalf("non-DBSC session failed within cookie TTL: %d", resp.StatusCode)
	}
	clk.Advance(11 * time.Minute)
	if resp, _ := send(t, idlePlain, "GET", "/api/account", nil, ""); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("idle non-DBSC session survived short cookie expiry: %d", resp.StatusCode)
	}

	// Active browser without DBSC slides its short cookie on activity so it is
	// not logged out every 10 minutes, and expires once inactive past cookie TTL.
	activePlain := h.browser(true)
	h.loginEmailRaw(activePlain, "alice@example.com")
	for step := 1; step <= 10; step++ {
		clk.Advance(6 * time.Minute)
		if resp, body := send(t, activePlain, "GET", "/api/account", nil, ""); resp.StatusCode != http.StatusOK {
			t.Fatalf("active non-DBSC session ended early at step %d (%dm): %d %s", step, step*6, resp.StatusCode, body)
		}
	}
	clk.Advance(11 * time.Minute)
	if resp, _ := send(t, activePlain, "GET", "/api/account", nil, ""); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("inactive non-DBSC session survived short cookie expiry: %d", resp.StatusCode)
	}

	// DBSC-bound session refreshes repeatedly up to the 7d absolute ceiling
	// (within the 24h idle timeout), then stops even while active.
	b := h.browser(true)
	dev := newDBSCES256(t)
	login := h.loginEmailRaw(b, "alice@example.com")
	dbscID, resp, _ := h.dbscRegister(b, dev, login.Header.Get("Secure-Session-Registration"), clk.Now())
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("register: %d", resp.StatusCode)
	}
	for step := 1; step <= 13; step++ {
		clk.Advance(12 * time.Hour)
		ch, resp, body := h.dbscChallenge(b, dbscID)
		if resp.StatusCode != http.StatusForbidden || ch == "" {
			t.Fatalf("step %d challenge: %d %s", step, resp.StatusCode, body)
		}
		if resp, body := h.dbscRefreshWithProof(b, dbscID, dev.signProof(t, ch, false, clk.Now())); resp.StatusCode != http.StatusOK {
			t.Fatalf("step %d refresh: %d %s", step, resp.StatusCode, body)
		}
	}
	// Total elapsed: 6d12h; advance 13h past the 7d absolute ceiling.
	clk.Advance(13 * time.Hour)
	ch, resp, body := h.dbscChallenge(b, dbscID)
	if resp.StatusCode != http.StatusUnauthorized || ch != "" || !strings.Contains(body, `"continue":false`) {
		t.Fatalf("session survived 7d absolute expiry: %d ch=%q body=%s", resp.StatusCode, ch, body)
	}

	// Logout deletes the session and its associated DBSC public key.
	b2 := h.browser(true)
	dev2 := newDBSCES256(t)
	login2 := h.loginEmailRaw(b2, "alice@example.com")
	dbscID2, resp, _ := h.dbscRegister(b2, dev2, login2.Header.Get("Secure-Session-Registration"), clk.Now())
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("register 2: %d", resp.StatusCode)
	}
	if resp, body := call(t, b2, "POST", "/api/logout", nil); resp.StatusCode != http.StatusNoContent {
		t.Fatalf("logout: %d %s", resp.StatusCode, body)
	}
	if _, _, err := h.store.SessionByDBSCID(t.Context(), dbscID2); err == nil {
		t.Fatal("DBSC public key survived logout")
	}
}

func TestPasskeyStepUpRequiredAndSessionRotation(t *testing.T) {
	h := newHarness(t)
	clk := newTestClock()
	h.srv.SetClock(clk.Now)

	// Admin signs in, binds DBSC, and registers a passkey.
	b := h.browser(true)
	dev := newDBSCES256(t)
	login := h.loginEmailRaw(b, "admin@example.com")
	dbscID, resp, _ := h.dbscRegister(b, dev, login.Header.Get("Secure-Session-Registration"), clk.Now())
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("register dbsc: %d", resp.StatusCode)
	}
	beforeRegCookie := sessionCookie(b).Value
	_, bootBeforeReg := page(t, b, "/")

	// Registering the first passkey is allowed without step-up and rotates the session.
	auth := newSoftAuthenticator(t)
	h.registerPasskey(b, auth)
	afterRegCookie := sessionCookie(b).Value
	if afterRegCookie == beforeRegCookie {
		t.Fatal("session cookie did not rotate after registering passkey")
	}
	if _, _, err := h.store.SessionByToken(t.Context(), beforeRegCookie); err == nil {
		t.Fatal("pre-registration session token still valid")
	}
	_, bootAfterReg := page(t, b, "/")
	if bootAfterReg.CSRF == bootBeforeReg.CSRF {
		t.Fatal("CSRF token did not rotate after registering passkey")
	}

	// Sensitive actions now require step-up (403 + step_up_required: true).
	sensitiveCalls := []struct {
		name   string
		method string
		path   string
		body   any
	}{
		{"create subdomain", "POST", "/api/subdomains", map[string]any{"name": "secapp", "access": "private"}},
		{"add account key", "POST", "/api/account/keys", map[string]any{"keys": "ssh-ed25519 AAAA", "name": "k"}},
		{"admin invite user", "POST", "/api/admin/users", map[string]any{"email": "bob@example.com", "role": "user"}},
	}
	for _, sc := range sensitiveCalls {
		resp, body := send(t, b, sc.method, sc.path, sc.body, bootAfterReg.CSRF)
		if resp.StatusCode != http.StatusForbidden || !strings.Contains(body, `"step_up_required":true`) {
			t.Errorf("%s without step-up: got %d %s, want 403 step_up_required", sc.name, resp.StatusCode, body)
		}
	}

	// Step-up without User Verification (UP only, UV=0) is rejected.
	resp, opts := postJSON(t, b, "/api/auth/step-up/options", nil, bootAfterReg.CSRF)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("step-up options: %d %s", resp.StatusCode, opts)
	}
	if resp, body := postJSON(t, b, "/api/auth/step-up", auth.getWithFlags(t, opts, "http://"+domain, 0x01), bootAfterReg.CSRF); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("step-up without UV accepted: %d %s", resp.StatusCode, body)
	}

	// Valid step-up with UV rotates session ID, cookie token, and CSRF token.
	sessBefore, _, err := h.store.SessionByToken(t.Context(), afterRegCookie)
	if err != nil {
		t.Fatal(err)
	}
	stepUpToken, newCSRF := h.stepUp(b, auth)
	afterStepUpCookie := sessionCookie(b).Value
	if afterStepUpCookie == afterRegCookie || newCSRF == bootAfterReg.CSRF {
		t.Fatal("step-up did not rotate session cookie and CSRF token")
	}
	sessAfter, _, err := h.store.SessionByToken(t.Context(), afterStepUpCookie)
	if err != nil {
		t.Fatal(err)
	}
	if sessAfter.ID == sessBefore.ID {
		t.Fatal("step-up did not rotate session ID")
	}
	if sessAfter.DBSCID != dbscID {
		t.Fatalf("step-up lost DBSC binding: got %q, want %q", sessAfter.DBSCID, dbscID)
	}

	// Sensitive action succeeds with the single-use X-Step-Up-Token.
	resp, body := sendWithHeaders(t, b, "POST", "/api/subdomains", map[string]any{"name": "secapp", "access": "private"}, newCSRF, map[string]string{"X-Step-Up-Token": stepUpToken})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create subdomain with step-up: %d %s", resp.StatusCode, body)
	}

	// Reusing the same step-up token for a second sensitive action is refused.
	resp, body = sendWithHeaders(t, b, "POST", "/api/admin/users", map[string]any{"email": "bob@example.com", "role": "user"}, newCSRF, map[string]string{"X-Step-Up-Token": stepUpToken})
	if resp.StatusCode != http.StatusForbidden || !strings.Contains(body, `"step_up_required":true`) {
		t.Fatalf("reused step-up token accepted: %d %s", resp.StatusCode, body)
	}

	// Step-up is also required for inviting guests and adding a 2nd passkey.
	bob, _ := h.store.EnsureUser(t.Context(), "bob@example.com")
	resp, body = send(t, b, "POST", "/api/subdomains/secapp/guests", map[string]any{"user_id": bob.ID}, newCSRF)
	if resp.StatusCode != http.StatusForbidden || !strings.Contains(body, `"step_up_required":true`) {
		t.Fatalf("invite guest without step-up: %d %s", resp.StatusCode, body)
	}
	tokGuest, newCSRF := h.stepUp(b, auth)
	resp, body = sendWithHeaders(t, b, "POST", "/api/subdomains/secapp/guests", map[string]any{"user_id": bob.ID}, newCSRF, map[string]string{"X-Step-Up-Token": tokGuest})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("invite guest with step-up: %d %s", resp.StatusCode, body)
	}

	// Adding a second passkey requires step-up, and step-up uses its own cookie
	// so the passkey registration ceremony stays intact across the 403 -> retry.
	auth2 := newSoftAuthenticator(t)
	resp, regOpts := postJSON(t, b, "/api/account/passkeys/options", nil, newCSRF)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("2nd passkey options: %d %s", resp.StatusCode, regOpts)
	}
	att := auth2.create(t, regOpts, "http://"+domain)
	if resp, body := postJSON(t, b, "/api/account/passkeys?name=Second", att, newCSRF); resp.StatusCode != http.StatusForbidden || !strings.Contains(string(body), `"step_up_required":true`) || !strings.Contains(string(body), `"email"`) {
		t.Fatalf("2nd passkey without step-up: %d %s", resp.StatusCode, body)
	}
	tokPasskey, newCSRF := h.stepUp(b, auth)
	resp, body = sendWithHeaders(t, b, "POST", "/api/account/passkeys?name=Second", att, newCSRF, map[string]string{"X-Step-Up-Token": tokPasskey})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("2nd passkey with step-up: %d %s", resp.StatusCode, body)
	}
	if csrf := resp.Header.Get("X-CSRF-Token"); csrf != "" {
		newCSRF = csrf
	}

	// Adding a 3rd passkey from a device without an existing passkey works via
	// the email confirmation code step-up fallback.
	auth3 := newSoftAuthenticator(t)
	resp, regOpts3 := postJSON(t, b, "/api/account/passkeys/options", nil, newCSRF)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("3rd passkey options: %d %s", resp.StatusCode, regOpts3)
	}
	att3 := auth3.create(t, regOpts3, "http://"+domain)
	if resp, body := send(t, b, "POST", "/api/auth/step-up/email", map[string]any{}, newCSRF); resp.StatusCode != http.StatusOK {
		t.Fatalf("start email step-up: %d %s", resp.StatusCode, body)
	}
	stepCode := h.mail.code(t, "admin@example.com")
	resp, body = send(t, b, "POST", "/api/auth/step-up/email/verify", map[string]any{"code": stepCode}, newCSRF)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("verify email step-up: %d %s", resp.StatusCode, body)
	}
	var emailStepRes struct {
		Token string `json:"step_up_token"`
		CSRF  string `json:"csrf"`
	}
	if err := json.Unmarshal([]byte(body), &emailStepRes); err != nil || emailStepRes.Token == "" || emailStepRes.CSRF == "" {
		t.Fatalf("email step-up response: %s (%v)", body, err)
	}
	newCSRF = emailStepRes.CSRF
	if resp, body := sendWithHeaders(t, b, "POST", "/api/account/passkeys?name=Third", att3, newCSRF, map[string]string{"X-Step-Up-Token": emailStepRes.Token}); resp.StatusCode != http.StatusOK {
		t.Fatalf("3rd passkey with email step-up: %d %s", resp.StatusCode, body)
	}

	// Expired step-up token is rejected.
	tokExp, newCSRF := h.stepUp(b, auth)
	clk.Advance(3 * time.Minute)
	resp, body = sendWithHeaders(t, b, "POST", "/api/admin/users", map[string]any{"email": "carol@example.com", "role": "user"}, newCSRF, map[string]string{"X-Step-Up-Token": tokExp})
	if resp.StatusCode != http.StatusForbidden || !strings.Contains(body, `"step_up_required":true`) {
		t.Fatalf("expired step-up token accepted: %d %s", resp.StatusCode, body)
	}

	// DBSC refresh continues working seamlessly after multiple session ID rotations.
	clk.Advance(11 * time.Minute)
	ch, resp, body := h.dbscChallenge(b, dbscID)
	if resp.StatusCode != http.StatusForbidden || ch == "" {
		t.Fatalf("dbsc challenge after rotations: %d %s", resp.StatusCode, body)
	}
	if resp, body := h.dbscRefreshWithProof(b, dbscID, dev.signProof(t, ch, false, clk.Now())); resp.StatusCode != http.StatusOK {
		t.Fatalf("dbsc refresh after rotations: %d %s", resp.StatusCode, body)
	}
}

func TestProtectedTunnelWithDBSCShortCookieAndStripping(t *testing.T) {
	h := newHarness(t)
	clk := newTestClock()
	h.srv.SetClock(clk.Now)

	_, _, key := h.setup("alice@example.com", "priv", store.AccessPrivate)
	c, err := h.dial(key, "x")
	if err != nil {
		t.Fatal(err)
	}
	c.forward(t, "priv", 80, backend(t))

	// Sign in and bind DBSC.
	b := h.browser(true)
	dev := newDBSCES256(t)
	login := h.loginEmailRaw(b, "alice@example.com")
	dbscID, resp, _ := h.dbscRegister(b, dev, login.Header.Get("Secure-Session-Registration"), clk.Now())
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("register dbsc: %d", resp.StatusCode)
	}

	// Open the protected tunnel; backend must see app cookies but zero intergate cookies.
	tunnelURL, _ := url.Parse("http://priv." + domain + "/hello")
	b.Jar.SetCookies(tunnelURL, []*http.Cookie{{Name: "app", Value: "ok"}})
	resp, body := get(t, b, tunnelURL.String())
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, `cookie="app=ok"`) || strings.Contains(body, "intergate") {
		t.Fatalf("tunnel response: %d\n%s", resp.StatusCode, body)
	}

	// Advance past the 10-minute short cookie lifetime.
	clk.Advance(11 * time.Minute)
	// Tunnel redirects to /tunnel-auth -> /login while dashboard cookie is expired.
	noFollow := h.browser(false)
	noFollow.Jar = b.Jar
	resp, _ = get(t, noFollow, tunnelURL.String())
	if resp.StatusCode != http.StatusFound || !strings.Contains(resp.Header.Get("Location"), "/tunnel-auth") {
		t.Fatalf("expired tunnel cookie did not redirect to /tunnel-auth: %d %q", resp.StatusCode, resp.Header.Get("Location"))
	}

	// Browser refreshes its DBSC dashboard session, then opening the tunnel succeeds seamlessly.
	ch, _, _ := h.dbscChallenge(b, dbscID)
	if resp, body := h.dbscRefreshWithProof(b, dbscID, dev.signProof(t, ch, false, clk.Now())); resp.StatusCode != http.StatusOK {
		t.Fatalf("dbsc refresh: %d %s", resp.StatusCode, body)
	}
	resp, body = get(t, b, tunnelURL.String())
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, `cookie="app=ok"`) || strings.Contains(body, "intergate") {
		t.Fatalf("tunnel after dbsc refresh: %d\n%s", resp.StatusCode, body)
	}

	// Signing out of the dashboard immediately revokes tunnel access within the 10m window.
	if resp, body := call(t, b, "POST", "/api/logout", nil); resp.StatusCode != http.StatusNoContent {
		t.Fatalf("logout: %d %s", resp.StatusCode, body)
	}
	resp, _ = get(t, noFollow, tunnelURL.String())
	if resp.StatusCode != http.StatusFound || !strings.Contains(resp.Header.Get("Location"), "/tunnel-auth") {
		t.Fatalf("tunnel stayed accessible after dashboard logout: %d %q", resp.StatusCode, resp.Header.Get("Location"))
	}

	// Active non-DBSC browser keeps tunnel access alive past 10m without re-login.
	plain := h.browser(true)
	h.loginEmailRaw(plain, "alice@example.com")
	if resp, body := get(t, plain, tunnelURL.String()); resp.StatusCode != http.StatusOK || strings.Contains(body, "intergate") {
		t.Fatalf("non-DBSC initial tunnel request: %d\n%s", resp.StatusCode, body)
	}
	noFollowPlain := h.browser(false)
	noFollowPlain.Jar = plain.Jar
	for step := 1; step <= 3; step++ {
		clk.Advance(6 * time.Minute)
		resp, body := get(t, noFollowPlain, tunnelURL.String())
		if resp.StatusCode != http.StatusOK || strings.Contains(body, "intergate") {
			t.Fatalf("active non-DBSC tunnel failed at step %d (%dm): %d loc=%q", step, step*6, resp.StatusCode, resp.Header.Get("Location"))
		}
	}

	// Re-login revokes any previous session cookie.
	b3 := h.browser(true)
	h.loginEmailRaw(b3, "alice@example.com")
	oldTok := sessionCookie(b3).Value
	h.loginEmailRaw(b3, "alice@example.com")
	if _, _, err := h.store.SessionByToken(t.Context(), oldTok); err == nil {
		t.Fatal("previous session survived re-login")
	}
	_ = fmt.Sprint(dbscID)
}
