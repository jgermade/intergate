package web

import (
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestSigner(t *testing.T) {
	s := signer{key: []byte(strings.Repeat("k", 32))}
	type claims struct{ A string }
	tok := s.sign("one", claims{"x"}, time.Minute)

	var got claims
	if err := s.verify("one", tok, &got); err != nil || got.A != "x" {
		t.Fatalf("verify = %v, %+v", err, got)
	}
	if s.verify("two", tok, &got) == nil {
		t.Error("token accepted for another purpose")
	}
	if s.verify("one", tok[:len(tok)-2]+"AA", &got) == nil {
		t.Error("tampered token accepted")
	}
	other := signer{key: []byte(strings.Repeat("o", 32))}
	if other.verify("one", tok, &got) == nil {
		t.Error("token accepted with another key")
	}
	if s.verify("one", s.sign("one", claims{"x"}, -time.Second), &got) == nil {
		t.Error("expired token accepted")
	}
}

func TestNonceSet(t *testing.T) {
	n := newNonceSet()
	exp := time.Now().Add(time.Minute)
	if !n.use("a", exp) || n.use("a", exp) {
		t.Fatal("nonce reuse not detected")
	}
}

func TestLocalPath(t *testing.T) {
	for in, want := range map[string]string{
		"/x?y=1":            "/x?y=1",
		"":                  "/",
		"//evil.com":        "/",
		"/\\evil.com":       "/",
		"https://evil.com/": "/",
		"x":                 "/",
	} {
		if got := localPath(in); got != want {
			t.Errorf("localPath(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestStripCookies(t *testing.T) {
	r := httptest.NewRequest("GET", "/", nil)
	r.Header.Add("Cookie", "a=1; intergate-access=secret; b=\"2\"; intergate=session")
	r.Header.Add("Cookie", "intergate-access=again")
	stripCookies(r, "intergate-access", "intergate")
	if got := r.Header.Get("Cookie"); got != `a=1; b="2"` {
		t.Errorf("Cookie = %q", got)
	}
	r = httptest.NewRequest("GET", "/", nil)
	r.Header.Set("Cookie", "intergate-access=x")
	stripCookies(r, "intergate-access")
	if _, ok := r.Header["Cookie"]; ok {
		t.Error("empty Cookie header left behind")
	}
}

func TestUnquoteSFString(t *testing.T) {
	for in, want := range map[string]string{
		`"abc-123"`:         "abc-123",
		`  "a\"b\\c"  `:     `a"b\c`,
		`bare-token.sig.ok`: "bare-token.sig.ok",
		``:                  "",
	} {
		if got := unquoteSFString(in); got != want {
			t.Errorf("unquoteSFString(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestDBSCStoreSingleUseAndExpiry(t *testing.T) {
	ds := newDBSCStore()
	now := time.Now()
	nonce := ds.issue("ref", "sess-1", now)

	// Wrong target or kind burns the nonce and fails.
	if ds.consume("ref", "sess-2", nonce, now) {
		t.Fatal("consumed for wrong target")
	}
	if ds.consume("ref", "sess-1", nonce, now) {
		t.Fatal("replayed nonce after failed consume")
	}

	// Valid single-use consume succeeds once, fails on replay.
	nonce = ds.issue("ref", "sess-1", now)
	if !ds.consume("ref", "sess-1", nonce, now.Add(time.Minute)) {
		t.Fatal("valid nonce rejected")
	}
	if ds.consume("ref", "sess-1", nonce, now.Add(time.Minute)) {
		t.Fatal("replayed nonce accepted")
	}

	// Expired nonce is rejected.
	nonce = ds.issue("ref", "sess-1", now)
	if ds.consume("ref", "sess-1", nonce, now.Add(dbscChallengeTTL+time.Second)) {
		t.Fatal("expired nonce accepted")
	}
}

func TestStepUpStoreSingleUseAndExpiry(t *testing.T) {
	st := newStepUpStore()
	now := time.Now()
	tok := st.issue("s1", 42, now)
	if st.consume(tok, "s2", 42, now) {
		t.Fatal("accepted for wrong session")
	}
	// Failed attempt burned token.
	if st.consume(tok, "s1", 42, now) {
		t.Fatal("replayed after wrong session")
	}

	tok = st.issue("s1", 42, now)
	if !st.consume(tok, "s1", 42, now.Add(time.Minute)) {
		t.Fatal("valid step-up token rejected")
	}
	if st.consume(tok, "s1", 42, now.Add(time.Minute)) {
		t.Fatal("step-up token reused")
	}

	tok = st.issue("s1", 42, now)
	if st.consume(tok, "s1", 42, now.Add(stepUpTTL+time.Second)) {
		t.Fatal("expired step-up token accepted")
	}
}
