package e2e

import (
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jgermade/intergate/internal/store"
)

type sessionsState struct {
	Unbound  int   `json:"unbound_minutes"`
	Choices  []int `json:"choices"`
	Editable bool  `json:"editable"`
}

func (h *harness) setLifetime(c *http.Client, minutes int) {
	h.t.Helper()
	resp, body := call(h.t, c, "PUT", "/api/admin/sessions", map[string]int{"unbound_minutes": minutes})
	if st := decode[sessionsState](h.t, body); resp.StatusCode != http.StatusOK || st.Unbound != minutes {
		h.t.Fatalf("set the lifetime to %d: %d %s", minutes, resp.StatusCode, body)
	}
}

func signedIn(t *testing.T, c *http.Client) bool {
	t.Helper()
	resp, _ := send(t, c, "GET", "/api/account", nil, "")
	return resp.StatusCode == http.StatusOK
}

func cookieAge(resp *http.Response, name string) int {
	for _, ck := range resp.Cookies() {
		if ck.Name == name {
			return ck.MaxAge
		}
	}
	return 0
}

func TestUnboundSessionLifetime(t *testing.T) {
	h := newHarness(t)
	clk := newTestClock()
	h.srv.SetClock(clk.Now)
	helperUser, _ := h.store.EnsureUser(t.Context(), "helper@example.com")
	h.store.SetUserRole(t.Context(), helperUser.ID, store.RoleAdmin)

	owner, helper, alice := h.browser(true), h.browser(true), h.browser(true)
	h.loginEmailRaw(owner, "admin@example.com")
	h.loginEmailRaw(helper, "helper@example.com")
	h.loginEmailRaw(alice, "alice@example.com")

	resp, body := call(t, owner, "GET", "/api/admin/sessions", nil)
	if st := decode[sessionsState](t, body); resp.StatusCode != http.StatusOK || st.Unbound != 10 || !st.Editable || !slices.Equal(st.Choices, []int{10, 60, 720, 1440}) {
		t.Fatalf("owner view: %d %s", resp.StatusCode, body)
	}
	if _, body := call(t, helper, "GET", "/api/admin/sessions", nil); decode[sessionsState](t, body).Editable {
		t.Errorf("admin view: %s", body)
	}
	twelve := map[string]int{"unbound_minutes": 720}
	if resp, _ := call(t, helper, "PUT", "/api/admin/sessions", twelve); resp.StatusCode != http.StatusForbidden {
		t.Errorf("an admin changed it: %d", resp.StatusCode)
	}
	if resp, _ := call(t, alice, "GET", "/api/admin/sessions", nil); resp.StatusCode != http.StatusNotFound {
		t.Errorf("a user saw it: %d", resp.StatusCode)
	}
	if resp, _ := call(t, owner, "PUT", "/api/admin/sessions", map[string]int{"unbound_minutes": 100000}); resp.StatusCode != http.StatusBadRequest {
		t.Errorf("any lifetime is accepted: %d", resp.StatusCode)
	}

	h.setLifetime(owner, 720)
	// Whoever was signed in gets it with their next request, and a new
	// session has it from the start.
	if resp, _ := send(t, alice, "GET", "/api/account", nil, ""); cookieAge(resp, "intergate") != 12*3600 {
		t.Errorf("extended cookie: %v", resp.Cookies())
	}
	fresh := h.browser(true)
	if resp := h.loginEmailRaw(fresh, "alice@example.com"); cookieAge(resp, "intergate") != 12*3600 {
		t.Errorf("new cookie: %v", resp.Cookies())
	}
	// It counts from the last use, not from the sign-in.
	for range 3 {
		clk.Advance(11 * time.Hour)
		if !signedIn(t, alice) {
			t.Fatal("signed out within 12 hours of use")
		}
	}
	if signedIn(t, fresh) {
		t.Fatal("still signed in after 33 hours without use")
	}
	clk.Advance(12*time.Hour + time.Second)
	if signedIn(t, alice) {
		t.Fatal("still signed in after 12 hours without use")
	}

	// Seven days since the sign-in are the most.
	h.loginEmailRaw(alice, "alice@example.com")
	for range 16 {
		clk.Advance(10 * time.Hour)
		if !signedIn(t, alice) {
			t.Fatal("signed out within the 7 days")
		}
	}
	clk.Advance(9 * time.Hour)
	if signedIn(t, alice) {
		t.Fatal("still signed in after 7 days")
	}

	// A shorter time applies at once.
	h.loginEmailRaw(owner, "admin@example.com")
	h.loginEmailRaw(alice, "alice@example.com")
	h.setLifetime(owner, 10)
	clk.Advance(11 * time.Minute)
	if signedIn(t, alice) {
		t.Fatal("a shorter time did not reach a session in place")
	}
}

func TestUnboundLifetimeLeavesBoundSessions(t *testing.T) {
	h := newHarness(t)
	clk := newTestClock()
	h.srv.SetClock(clk.Now)
	owner := h.browser(true)
	h.loginEmailRaw(owner, "admin@example.com")
	h.setLifetime(owner, 1440)
	if !signedIn(t, owner) { // gets the new lifetime
		t.Fatal("the owner is signed out")
	}

	b := h.browser(true)
	login := h.loginEmailRaw(b, "alice@example.com")
	_, resp, body := h.dbscRegister(b, newDBSCES256(t), login.Header.Get("Secure-Session-Registration"), clk.Now())
	if resp.StatusCode != http.StatusOK || cookieAge(resp, "intergate") != 600 {
		t.Fatalf("bind: %d %s %v", resp.StatusCode, body, resp.Cookies())
	}
	// The Account page tells one from the other.
	if _, body := send(t, b, "GET", "/api/account", nil, ""); !strings.Contains(body, `"session":{"bound":true,"idle_minutes":1440}`) {
		t.Errorf("bound session in the account: %s", body)
	}
	h.setLifetime(owner, 60)
	if _, body := send(t, owner, "GET", "/api/account", nil, ""); !strings.Contains(body, `"session":{"bound":false,"idle_minutes":60}`) {
		t.Errorf("unbound session in the account: %s", body)
	}
	h.setLifetime(owner, 1440)
	// Registering a passkey and a step-up rotate it, and keep it short.
	auth := newSoftAuthenticator(t)
	h.registerPasskey(b, auth)
	h.stepUp(b, auth)
	clk.Advance(11 * time.Minute)
	if signedIn(t, b) {
		t.Fatal("a bound session's cookie outlived its 10 minutes")
	}

	// They keep the longer time where the browser can't bind.
	auth = newSoftAuthenticator(t)
	h.registerPasskey(owner, auth)
	h.stepUp(owner, auth)
	clk.Advance(23 * time.Hour)
	if !signedIn(t, owner) {
		t.Fatal("rotating shortened an unbound session")
	}
	// With a passkey, changing it asks for a step-up.
	if resp, _ := call(t, owner, "PUT", "/api/admin/sessions", map[string]int{"unbound_minutes": 60}); resp.StatusCode != http.StatusForbidden {
		t.Errorf("changed without a step-up: %d", resp.StatusCode)
	}
}

func TestUnboundLifetimeOnTunnels(t *testing.T) {
	h := newHarness(t)
	clk := newTestClock()
	h.srv.SetClock(clk.Now)
	owner := h.browser(true)
	h.loginEmailRaw(owner, "admin@example.com")
	h.setLifetime(owner, 60)

	_, _, key := h.setup("alice@example.com", "priv", store.AccessPrivate)
	c, err := h.dial(key, "x")
	if err != nil {
		t.Fatal(err)
	}
	c.forward(t, "priv", 80, backend(t))
	b := h.browser(true)
	h.loginEmailRaw(b, "alice@example.com")
	open := func() *http.Response {
		resp, _ := get(t, b, "http://priv."+domain+"/")
		return resp
	}
	if resp := open(); resp.StatusCode != http.StatusOK || resp.Request.URL.Host != "priv."+domain {
		t.Fatalf("open the tunnel: %d %s", resp.StatusCode, resp.Request.URL)
	}
	// Only the tunnel's own cookie from here: no detour by the dashboard.
	b.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	for range 4 {
		clk.Advance(50 * time.Minute)
		if resp := open(); resp.StatusCode != http.StatusOK || cookieAge(resp, "intergate-access") != 3600 {
			t.Fatalf("in use: %d %v", resp.StatusCode, resp.Cookies())
		}
	}
	h.loginEmailRaw(owner, "admin@example.com")
	h.setLifetime(owner, 10)
	clk.Advance(11 * time.Minute)
	if resp := open(); resp.StatusCode == http.StatusOK {
		t.Fatal("the tunnel's cookie outlived the session")
	}
}

func TestUnboundLifetimeWithinConfig(t *testing.T) {
	h := newHarness(t)
	if err := h.srv.Settings().SetUnboundTTL(t.Context(), 24*time.Hour); err != nil {
		t.Fatal(err)
	}
	h.cfg.Auth.SessionIdleTTL = 2 * time.Hour
	set := h.srv.Settings()
	if got := set.UnboundTTL(); got != 2*time.Hour {
		t.Errorf("lifetime over session_idle_ttl: %s", got)
	}
	if got := set.UnboundChoices(); !slices.Equal(got, []time.Duration{10 * time.Minute, time.Hour}) {
		t.Errorf("choices: %v", got)
	}
}
