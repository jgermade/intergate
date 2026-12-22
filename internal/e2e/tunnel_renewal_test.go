package e2e

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/jgermade/intergate/internal/store"
)

const renewPath = "/__intergate/renew"
const renewOptIn = "X-Intergate-Renew"

func renewalRequest(t *testing.T, c *http.Client, method, address, origin, body string, headers map[string]string) (*http.Response, string) {
	t.Helper()
	r, err := http.NewRequest(method, address, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	if origin != "" {
		r.Header.Set("Origin", origin)
	}
	if body != "" {
		r.Header.Set("Content-Type", "application/json")
	}
	for name, value := range headers {
		r.Header.Set(name, value)
	}
	resp, err := c.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	return resp, readBody(t, resp)
}

func requireRenewalGrant(t *testing.T, c *http.Client, origin string) string {
	t.Helper()
	resp, body := renewalRequest(t, c, "POST", "http://"+domain+renewPath, origin, "{}", nil)
	if resp.StatusCode != http.StatusOK ||
		resp.Header.Get("Access-Control-Allow-Origin") != origin ||
		resp.Header.Get("Access-Control-Allow-Credentials") != "true" ||
		resp.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("issue renewal: status=%d CORS=%q", resp.StatusCode, resp.Header.Get("Access-Control-Allow-Origin"))
	}
	var grant struct {
		Token string `json:"token"`
	}
	if err := json.Unmarshal([]byte(body), &grant); err != nil || grant.Token == "" {
		t.Fatalf("renewal grant missing or malformed")
	}
	if resp.Header.Get("Location") != "" {
		t.Fatal("renewal issued a redirect")
	}
	return grant.Token
}

func redeemRenewal(t *testing.T, c *http.Client, address, origin, token string) (*http.Response, string) {
	t.Helper()
	body, _ := json.Marshal(map[string]string{"token": token})
	return renewalRequest(t, c, "POST", address+renewPath, origin, string(body), nil)
}

func TestProtectedTunnelAPIRenewalRequiresDBSCRefreshAndNoReplay(t *testing.T) {
	h := newHarness(t)
	clk := newTestClock()
	h.srv.SetClock(clk.Now)

	_, _, key := h.setup("alice@example.com", "priv", store.AccessPrivate)
	c, err := h.dial(key, "x")
	if err != nil {
		t.Fatal(err)
	}
	// The backend must never see intergate cookies or the reserved opt-in header.
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "backend %s cookie=%q renew=%q", r.Method, r.Header.Get("Cookie"), r.Header.Get(renewOptIn))
	}))
	t.Cleanup(s.Close)
	if !c.forward(t, "priv", 80, s) {
		t.Fatal("failed to open tunnel")
	}
	_, _, otherKey := h.setup("alice@example.com", "other", store.AccessPrivate)
	other, err := h.dial(otherKey, "x")
	if err != nil {
		t.Fatal(err)
	}
	if !other.forward(t, "other", 80, backend(t)) {
		t.Fatal("failed to open second tunnel")
	}

	b := h.browser(true)
	dev := newDBSCES256(t)
	login := h.loginEmailRaw(b, "alice@example.com")
	dbscID, resp, _ := h.dbscRegister(b, dev, login.Header.Get("Secure-Session-Registration"), clk.Now())
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("register DBSC: %d", resp.StatusCode)
	}
	origin := "http://priv." + domain
	otherOrigin := "http://other." + domain
	u, _ := url.Parse(origin)
	b.Jar.SetCookies(u, []*http.Cookie{{Name: "app", Value: "ok"}})
	if resp, body := get(t, b, origin+"/api/status"); resp.StatusCode != http.StatusOK ||
		!strings.Contains(body, `cookie="app=ok"`) {
		t.Fatalf("legacy navigation failed: %d %q", resp.StatusCode, body)
	}
	noFollow := h.browser(false)
	noFollow.Jar = b.Jar

	// After the short cookie expires, an opted-in read never redirects to a
	// cross-origin dashboard or contacts the backend; legacy navigation does.
	clk.Advance(11 * time.Minute)
	before := h.registry.Get("priv").Stats().Requests
	resp, body := renewalRequest(t, noFollow, "GET", origin+"/api/status", "", "", map[string]string{renewOptIn: "1"})
	var challenge struct {
		Code     string `json:"code"`
		RenewURL string `json:"renew_url"`
	}
	if resp.StatusCode != http.StatusUnauthorized || resp.Header.Get("Location") != "" ||
		resp.Header.Get("Cache-Control") != "no-store" ||
		resp.Header.Get("Referrer-Policy") != "no-referrer" ||
		resp.Header.Get("X-Content-Type-Options") != "nosniff" ||
		json.Unmarshal([]byte(body), &challenge) != nil ||
		challenge.Code != "intergate_access_required" || challenge.RenewURL != "http://"+domain+renewPath {
		t.Fatalf("API challenge: %d %s", resp.StatusCode, body)
	}
	if resp, _ := renewalRequest(t, noFollow, "HEAD", origin+"/api/status", "", "", map[string]string{renewOptIn: "1"}); resp.StatusCode != http.StatusUnauthorized || resp.Header.Get("Location") != "" ||
		resp.Header.Get("X-Intergate-Access-Required") != "1" || resp.Header.Get("X-Intergate-Renew-URL") != challenge.RenewURL {
		t.Fatalf("opted-in HEAD was not rejected without redirect: %d", resp.StatusCode)
	}
	if resp, _ := get(t, noFollow, origin+"/api/status"); resp.StatusCode != http.StatusFound || !strings.Contains(resp.Header.Get("Location"), "/tunnel-auth") {
		t.Fatalf("legacy navigation did not redirect: %d", resp.StatusCode)
	}
	if resp, body := renewalRequest(t, noFollow, "POST", origin+"/api/change", origin, "{}", map[string]string{renewOptIn: "1"}); resp.StatusCode != http.StatusUnauthorized || strings.Contains(body, challenge.Code) {
		t.Fatalf("write must not opt in to replay: %d %q", resp.StatusCode, body)
	}
	if got := h.registry.Get("priv").Stats().Requests; got != before {
		t.Fatalf("expired API access reached the backend: %d -> %d", before, got)
	}

	// The preflight does not require credentials, but allows only this
	// origin/method/header and no other API receives credentialed CORS.
	preflight := map[string]string{"Access-Control-Request-Method": "POST", "Access-Control-Request-Headers": "content-type"}
	resp, _ = renewalRequest(t, h.browser(false), "OPTIONS", challenge.RenewURL, origin, "", preflight)
	if resp.StatusCode != http.StatusNoContent || resp.Header.Get("Access-Control-Allow-Origin") != origin ||
		resp.Header.Get("Access-Control-Allow-Credentials") != "true" ||
		resp.Header.Get("Access-Control-Allow-Methods") != "POST" ||
		!strings.EqualFold(resp.Header.Get("Access-Control-Allow-Headers"), "content-type") {
		t.Fatalf("valid preflight failed: %d", resp.StatusCode)
	}
	resp, _ = renewalRequest(t, noFollow, "POST", challenge.RenewURL, origin, "{}", nil)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expired DBSC dashboard cookie issued a grant: %d", resp.StatusCode)
	}
	// The browser's ordinary cryptographic DBSC renewal proof is still
	// necessary. Test it using the same signed proof as other DBSC tests.
	ch, resp, _ := h.dbscChallenge(b, dbscID)
	if resp.StatusCode != http.StatusForbidden || ch == "" {
		t.Fatalf("DBSC challenge failed: %d", resp.StatusCode)
	}
	if resp, _ := h.dbscRefreshWithProof(b, dbscID, dev.signProof(t, ch, false, clk.Now())); resp.StatusCode != http.StatusOK {
		t.Fatalf("DBSC refresh failed: %d", resp.StatusCode)
	}
	grant := requireRenewalGrant(t, noFollow, origin)
	// A grant for priv cannot be used from another origin, on another tunnel,
	// or on the legacy navigation endpoint. Neither failed attempt consumes it.
	if resp, _ := redeemRenewal(t, noFollow, origin, otherOrigin, grant); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("cross-origin exchange accepted: %d", resp.StatusCode)
	}
	if resp, _ := redeemRenewal(t, noFollow, otherOrigin, otherOrigin, grant); resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("cross-host exchange accepted: %d", resp.StatusCode)
	}
	if resp, _ := get(t, noFollow, origin+"/__intergate/auth?token="+url.QueryEscape(grant)); resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("renewal grant accepted as a navigation token: %d", resp.StatusCode)
	}
	resp, _ = redeemRenewal(t, noFollow, origin, origin, grant)
	if resp.StatusCode != http.StatusNoContent || resp.Header.Get("Access-Control-Allow-Origin") != "" || resp.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("same-origin exchange: %d", resp.StatusCode)
	}
	cookies := resp.Cookies()
	if len(cookies) != 1 || cookies[0].Name != "intergate-access" || !cookies[0].HttpOnly ||
		cookies[0].Domain != "" || cookies[0].Path != "/" || cookies[0].SameSite != http.SameSiteLaxMode ||
		cookies[0].MaxAge <= 0 || time.Duration(cookies[0].MaxAge)*time.Second > h.cfg.Auth.EffectiveSessionCookieTTL() {
		t.Fatal("renewal returned an unexpected access-cookie policy")
	}
	sess, _, err := h.store.SessionByToken(t.Context(), sessionCookie(b).Value)
	if err != nil || cookies[0].Expires.After(sess.ExpiresAt) {
		t.Fatal("renewal cookie outlived the verified dashboard cookie")
	}
	if resp, _ := redeemRenewal(t, noFollow, origin, origin, grant); resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("renewal grant replay accepted: %d", resp.StatusCode)
	}
	if resp, body := renewalRequest(t, noFollow, "GET", origin+"/api/status", "", "", map[string]string{renewOptIn: "1"}); resp.StatusCode != http.StatusOK ||
		body != `backend GET cookie="app=ok" renew=""` {
		t.Fatalf("API did not recover on the same origin: %d %q", resp.StatusCode, body)
	}

	// The grant expires after two minutes (even if the dashboard session is
	// live); issue again and revoke the session before exchange.
	expired := requireRenewalGrant(t, noFollow, origin)
	clk.Advance(3 * time.Minute)
	if resp, _ := redeemRenewal(t, noFollow, origin, origin, expired); resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expired grant accepted: %d", resp.StatusCode)
	}
	// A grant issued with one minute left on a DBSC dashboard cookie
	// expires at that same cutoff, even though its usual two minutes
	// haven't elapsed and the device-bound session itself is still live.
	clk.Advance(6 * time.Minute)
	nearExpiry := requireRenewalGrant(t, noFollow, origin)
	clk.Advance(70 * time.Second)
	if resp, _ := redeemRenewal(t, noFollow, origin, origin, nearExpiry); resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("grant outlived verified short dashboard cookie: %d", resp.StatusCode)
	}
	ch, _, _ = h.dbscChallenge(b, dbscID)
	if resp, _ := h.dbscRefreshWithProof(b, dbscID, dev.signProof(t, ch, false, clk.Now())); resp.StatusCode != http.StatusOK {
		t.Fatalf("second DBSC refresh failed: %d", resp.StatusCode)
	}
	revoked := requireRenewalGrant(t, noFollow, origin)
	if err := h.store.DeleteSession(t.Context(), sess.ID); err != nil {
		t.Fatal(err)
	}
	if resp, _ := redeemRenewal(t, noFollow, origin, origin, revoked); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("grant survived session revocation: %d", resp.StatusCode)
	}
	if resp, _ := renewalRequest(t, noFollow, "GET", origin+"/api/status", "", "", map[string]string{renewOptIn: "1"}); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("access cookie survived session revocation: %d", resp.StatusCode)
	}
}

func TestTunnelRenewalOriginsAndPermissions(t *testing.T) {
	h := newHarness(t)
	owner, private, key := h.setup("alice@example.com", "priv", store.AccessPrivate)
	if err := h.store.SetUserCanInvite(t.Context(), owner.ID, true); err != nil {
		t.Fatal(err)
	}
	c, err := h.dial(key, "x")
	if err != nil {
		t.Fatal(err)
	}
	if !c.forward(t, "priv", 80, backend(t)) {
		t.Fatal("failed to open private tunnel")
	}
	_, _, publicKey := h.setup("alice@example.com", "public", store.AccessPublic)
	public, err := h.dial(publicKey, "x")
	if err != nil {
		t.Fatal(err)
	}
	if !public.forward(t, "public", 80, backend(t)) {
		t.Fatal("failed to open public tunnel")
	}

	alice := h.loggedIn("alice@example.com")
	bob, err := h.store.EnsureUser(t.Context(), "bob@example.com")
	if err != nil {
		t.Fatal(err)
	}
	guest := h.loggedIn("bob@example.com")
	origin := "http://priv." + domain
	dashboard := "http://" + domain
	preflight := map[string]string{"Access-Control-Request-Method": "POST", "Access-Control-Request-Headers": "content-type"}
	for _, invalid := range []string{
		"", "null", dashboard, "http://outside.test", "http://unknown." + domain,
		"http://public." + domain, origin + ":99", origin + "/x", origin + "?x=1", origin + "#x",
		"https://priv." + domain, "http://nested.priv." + domain, "http://user@priv." + domain,
	} {
		for _, method := range []string{"OPTIONS", "POST"} {
			resp, _ := renewalRequest(t, alice, method, dashboard+renewPath, invalid, "{}", preflight)
			if resp.StatusCode != http.StatusForbidden || resp.Header.Get("Access-Control-Allow-Origin") != "" || len(resp.Cookies()) != 0 {
				t.Fatalf("invalid origin %q (%s) granted access: %d", invalid, method, resp.StatusCode)
			}
		}
	}
	for _, reqHeaders := range []map[string]string{
		{"Access-Control-Request-Method": "GET", "Access-Control-Request-Headers": "content-type"},
		{"Access-Control-Request-Method": "POST", "Access-Control-Request-Headers": "content-type,x-csrf-token"},
	} {
		resp, _ := renewalRequest(t, alice, "OPTIONS", dashboard+renewPath, origin, "", reqHeaders)
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("unexpected preflight accepted: %d", resp.StatusCode)
		}
	}
	for _, body := range []string{"", "null", `{"host":"public"}`, "{}{}"} {
		resp, _ := renewalRequest(t, alice, "POST", dashboard+renewPath, origin, body, nil)
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("malformed renewal request accepted: %d", resp.StatusCode)
		}
	}
	// No general dashboard API is exposed by this new credentialed endpoint.
	if resp, _ := renewalRequest(t, alice, "GET", dashboard+"/api/account", origin, "", nil); resp.Header.Get("Access-Control-Allow-Origin") != "" {
		t.Fatal("general dashboard API exposed cross-origin")
	}
	// Only authorized users can issue grants, and deleting an invitation
	// between issuance and exchange prevents the grant from being used.
	if resp, _ := renewalRequest(t, guest, "POST", dashboard+renewPath, origin, "{}", nil); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("uninvited user obtained a grant: %d", resp.StatusCode)
	}
	invite, err := h.store.AddGuest(t.Context(), private.ID, bob.ID)
	if err != nil {
		t.Fatal(err)
	}
	token := requireRenewalGrant(t, guest, origin)
	if _, err := h.store.DeleteGuest(t.Context(), private.ID, invite.ID); err != nil {
		t.Fatal(err)
	}
	if resp, _ := redeemRenewal(t, guest, origin, origin, token); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("grant survived guest deletion: %d", resp.StatusCode)
	}
	// Cross-purpose separation also works in the opposite direction: a
	// navigation handoff token is not accepted by the new JSON endpoint.
	legacy := h.browser(false)
	legacy.Jar = alice.Jar
	resp, _ := get(t, legacy, dashboard+"/tunnel-auth?rd="+url.QueryEscape(origin+"/"))
	redirect, err := url.Parse(resp.Header.Get("Location"))
	if resp.StatusCode != http.StatusFound || err != nil {
		t.Fatal("legacy handoff failed")
	}
	if resp, _ := redeemRenewal(t, legacy, origin, origin, redirect.Query().Get("token")); resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("legacy navigation token accepted as API grant: %d", resp.StatusCode)
	}
}
