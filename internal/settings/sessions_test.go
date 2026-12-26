package settings

import (
	"testing"
	"time"
)

func TestUnboundTTLIsKept(t *testing.T) {
	st := openStore(t)
	s, _ := open(t, "", st, secret)
	if got := s.UnboundTTL(); got != 10*time.Minute {
		t.Errorf("default: %s", got)
	}
	for _, ttl := range []time.Duration{12 * time.Hour, 10 * time.Minute} {
		if err := s.SetUnboundTTL(t.Context(), ttl); err != nil {
			t.Fatal(err)
		}
		if s, _ = open(t, "", st, secret); s.UnboundTTL() != ttl {
			t.Errorf("after a restart: %s, want %s", s.UnboundTTL(), ttl)
		}
	}
	if err := s.SetUnboundTTL(t.Context(), 2*time.Hour); err == nil {
		t.Error("took a duration that is not listed")
	}
}
