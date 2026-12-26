package settings

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"time"

	"github.com/jgermade/intergate/internal/store"
)

// unboundKey stores, in minutes, how long sessions that are not bound to
// their device last unused. It is missing while the default is in use.
const unboundKey = "session_unbound_minutes"

// unboundTTLs are the longer lifetimes owners can choose from, besides the
// default (auth.session_cookie_ttl).
var unboundTTLs = []time.Duration{time.Hour, 12 * time.Hour, 24 * time.Hour}

func (s *Settings) loadSessions(ctx context.Context) error {
	raw, err := s.store.Setting(ctx, unboundKey)
	if errors.Is(err, store.ErrNotFound) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("load settings: %w", err)
	}
	minutes, err := strconv.Atoi(raw)
	if ttl := time.Duration(minutes) * time.Minute; err == nil && slices.Contains(unboundTTLs, ttl) {
		s.unbound = ttl
	}
	return nil
}

// UnboundTTL is how long a session lasts unused in a browser that can't
// bind it to its device (DBSC). The configuration file's inactivity and
// absolute limits cap what was chosen in the dashboard.
func (s *Settings) UnboundTTL() time.Duration {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.unbound == 0 {
		return s.cfg.Auth.EffectiveSessionCookieTTL()
	}
	return min(s.unbound, s.cfg.Auth.EffectiveSessionIdleTTL())
}

// UnboundChoices are the lifetimes to choose from: the default, and the
// longer ones the configuration file's limits allow.
func (s *Settings) UnboundChoices() []time.Duration {
	out := []time.Duration{s.cfg.Auth.EffectiveSessionCookieTTL()}
	idle := s.cfg.Auth.EffectiveSessionIdleTTL()
	for _, ttl := range unboundTTLs {
		if ttl <= idle {
			out = append(out, ttl)
		}
	}
	return out
}

// SetUnboundTTL changes UnboundTTL to one of UnboundChoices. Sessions with
// longer left are cut to it now; the rest get it with their next request.
func (s *Settings) SetUnboundTTL(ctx context.Context, ttl time.Duration) error {
	choices := s.UnboundChoices()
	if !slices.Contains(choices, ttl) {
		return inputError("Choose one of the listed durations.")
	}
	if err := s.saveUnbound(ctx, ttl, ttl == choices[0]); err != nil {
		return fmt.Errorf("save settings: %w", err)
	}
	return s.store.CapUnboundSessions(ctx, ttl)
}

func (s *Settings) saveUnbound(ctx context.Context, ttl time.Duration, isDefault bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if isDefault {
		if err := s.store.DeleteSetting(ctx, unboundKey); err != nil {
			return err
		}
		s.unbound = 0
		return nil
	}
	if err := s.store.SetSetting(ctx, unboundKey, strconv.Itoa(int(ttl/time.Minute))); err != nil {
		return err
	}
	s.unbound = ttl
	return nil
}
