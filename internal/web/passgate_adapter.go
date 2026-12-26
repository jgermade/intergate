package web

import (
	"context"
	"errors"
	"time"

	passgate "github.com/jgermade/passgate/go"

	g2smail "github.com/jgermade/intergate/internal/mail"
	"github.com/jgermade/intergate/internal/store"
)

// passgateStoreAdapter bridges intergate's existing SQLite store.Store to
// passgate.Store (UserStore + CredentialStore + SessionStore) without changing
// the database schema or losing existing users, roles, guests, subdomains, or
// passkeys.
type passgateStoreAdapter struct {
	s *store.Store
	// unboundTTL is Settings.UnboundTTL.
	unboundTTL func() time.Duration
}

func toPGUser(u *store.User) *passgate.User {
	if u == nil {
		return nil
	}
	return &passgate.User{
		ID:              u.ID,
		Email:           u.Email,
		Disabled:        u.Disabled,
		EmailVerifiedAt: u.CreatedAt.Unix(),
	}
}

func toPGSession(sess *store.Session) *passgate.Session {
	if sess == nil {
		return nil
	}
	return &passgate.Session{
		ID:                sess.ID,
		UserID:            sess.UserID,
		CSRFToken:         sess.CSRFToken,
		CreatedAt:         sess.CreatedAt,
		ExpiresAt:         sess.ExpiresAt,
		IdleExpiresAt:     sess.IdleExpiresAt,
		AbsoluteExpiresAt: sess.AbsoluteExpiresAt,
		DBSCID:            sess.DBSCID,
		DBSCPublicKey:     sess.DBSCPublicKey,
		DBSCAlg:           sess.DBSCAlg,
		PrevTokenUsed:     sess.PrevTokenUsed,
	}
}

func toStoreSession(sess *passgate.Session) *store.Session {
	if sess == nil {
		return nil
	}
	return &store.Session{
		ID:                sess.ID,
		UserID:            sess.UserID,
		CSRFToken:         sess.CSRFToken,
		CreatedAt:         sess.CreatedAt,
		ExpiresAt:         sess.ExpiresAt,
		IdleExpiresAt:     sess.IdleExpiresAt,
		AbsoluteExpiresAt: sess.AbsoluteExpiresAt,
		DBSCID:            sess.DBSCID,
		DBSCPublicKey:     sess.DBSCPublicKey,
		DBSCAlg:           sess.DBSCAlg,
		PrevTokenUsed:     sess.PrevTokenUsed,
	}
}

func toPGPasskey(p *store.Passkey) *passgate.PasskeyRecord {
	if p == nil {
		return nil
	}
	return &passgate.PasskeyRecord{
		ID:             p.ID,
		UserID:         p.UserID,
		CredentialID:   p.CredentialID,
		Name:           p.Name,
		CredentialJSON: p.Credential,
		CreatedAt:      p.CreatedAt,
		LastUsedAt:     p.LastUsedAt,
	}
}

func mapStoreErr(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, store.ErrNotFound) {
		return passgate.ErrNotFound
	}
	if errors.Is(err, store.ErrConflict) {
		return passgate.ErrConflict
	}
	return err
}

// --- passgate.UserStore ---

func (a *passgateStoreAdapter) UserByID(ctx context.Context, id int64) (*passgate.User, error) {
	u, err := a.s.UserByID(ctx, id)
	if err != nil {
		return nil, mapStoreErr(err)
	}
	return toPGUser(u), nil
}

func (a *passgateStoreAdapter) UserByEmail(ctx context.Context, email string) (*passgate.User, error) {
	u, err := a.s.UserByEmail(ctx, email)
	if err != nil {
		return nil, mapStoreErr(err)
	}
	return toPGUser(u), nil
}

func (a *passgateStoreAdapter) UserByUsername(_ context.Context, _ string) (*passgate.User, error) {
	return nil, passgate.ErrNotFound
}

func (a *passgateStoreAdapter) CreateUser(ctx context.Context, email, _ string, _ int64, _ time.Time) (*passgate.User, error) {
	u, err := a.s.EnsureUser(ctx, email)
	if err != nil {
		return nil, mapStoreErr(err)
	}
	return toPGUser(u), nil
}

func (a *passgateStoreAdapter) MarkEmailVerified(ctx context.Context, userID int64, _ time.Time) (*passgate.User, error) {
	return a.UserByID(ctx, userID)
}

func (a *passgateStoreAdapter) SetUserEmail(_ context.Context, _ int64, _ string, _ int64) (*passgate.User, error) {
	return nil, passgate.ErrForbidden
}

// --- passgate.CredentialStore ---

func (a *passgateStoreAdapter) PasswordHash(_ context.Context, _ int64) (string, error) {
	return "", nil
}

func (a *passgateStoreAdapter) SetPasswordHash(_ context.Context, _ int64, _ string) error {
	return passgate.ErrNotFound
}

func (a *passgateStoreAdapter) WebAuthnHandle(ctx context.Context, userID int64) ([]byte, error) {
	u, err := a.s.UserByID(ctx, userID)
	if err != nil {
		return nil, mapStoreErr(err)
	}
	return u.WebAuthnID, nil
}

func (a *passgateStoreAdapter) SetWebAuthnHandle(_ context.Context, _ int64, _ []byte) error {
	return nil
}

func (a *passgateStoreAdapter) UserIDByWebAuthnHandle(ctx context.Context, handle []byte) (int64, error) {
	u, err := a.s.UserByWebAuthnID(ctx, handle)
	if err != nil {
		return 0, mapStoreErr(err)
	}
	return u.ID, nil
}

func (a *passgateStoreAdapter) SetTOTPPending(_ context.Context, _ int64, _ []byte) error {
	return passgate.ErrNotFound
}

func (a *passgateStoreAdapter) ConfirmTOTP(_ context.Context, _ int64, _, _ int64, _ []string) error {
	return passgate.ErrNotFound
}

func (a *passgateStoreAdapter) TOTPByUser(_ context.Context, _ int64) (*passgate.TOTPRecord, error) {
	return nil, nil
}

func (a *passgateStoreAdapter) ListConfirmedTOTPs(_ context.Context) ([]*passgate.TOTPRecord, error) {
	return nil, nil
}

func (a *passgateStoreAdapter) UpdateTOTPStep(_ context.Context, _ int64, _ int64) error {
	return passgate.ErrNotFound
}

func (a *passgateStoreAdapter) ConsumeTOTPRecovery(_ context.Context, _ int64, _ string) (bool, error) {
	return false, nil
}

func (a *passgateStoreAdapter) DeleteTOTP(_ context.Context, _ int64) error {
	return nil
}

func (a *passgateStoreAdapter) AddPasskey(ctx context.Context, userID int64, name string, credentialID, credentialJSON []byte, _ time.Time) (*passgate.PasskeyRecord, error) {
	p, err := a.s.AddPasskey(ctx, userID, name, credentialID, credentialJSON, "")
	if err != nil {
		return nil, mapStoreErr(err)
	}
	return toPGPasskey(p), nil
}

func (a *passgateStoreAdapter) PasskeysByUser(ctx context.Context, userID int64) ([]*passgate.PasskeyRecord, error) {
	list, err := a.s.PasskeysByUser(ctx, userID)
	if err != nil {
		return nil, mapStoreErr(err)
	}
	out := make([]*passgate.PasskeyRecord, len(list))
	for i, p := range list {
		out[i] = toPGPasskey(p)
	}
	return out, nil
}

func (a *passgateStoreAdapter) UpdatePasskey(ctx context.Context, credentialID, credentialJSON []byte, _ time.Time) error {
	return mapStoreErr(a.s.UpdatePasskeyUse(ctx, credentialID, credentialJSON, ""))
}

func (a *passgateStoreAdapter) DeletePasskey(ctx context.Context, userID, passkeyID int64) error {
	return mapStoreErr(a.s.DeletePasskey(ctx, userID, passkeyID))
}

func (a *passgateStoreAdapter) AddAPIKey(_ context.Context, _ passgate.NewAPIKey) (*passgate.APIKeyRecord, error) {
	return nil, passgate.ErrForbidden
}

func (a *passgateStoreAdapter) APIKeyByHash(_ context.Context, _ [32]byte) (*passgate.APIKeyRecord, error) {
	return nil, passgate.ErrNotFound
}

func (a *passgateStoreAdapter) APIKeysByUser(_ context.Context, _ int64) ([]*passgate.APIKeyRecord, error) {
	return nil, nil
}

func (a *passgateStoreAdapter) TouchAPIKey(_ context.Context, _ int64, _ time.Time) error {
	return nil
}

func (a *passgateStoreAdapter) DeleteAPIKey(_ context.Context, _, _ int64) error {
	return passgate.ErrNotFound
}

func (a *passgateStoreAdapter) DeleteUserCredentials(_ context.Context, _ int64) error {
	return nil
}

// --- passgate.SessionStore ---

// unbound is how long a session that is not bound to its device lasts,
// which passgate's cookieTTL, 10 minutes at most, can't say.
func (a *passgateStoreAdapter) unbound(cookieTTL time.Duration) time.Duration {
	return max(cookieTTL, a.unboundTTL())
}

func (a *passgateStoreAdapter) CreateSession(ctx context.Context, userID int64, _ time.Time, cookieTTL, idleTTL, maxTTL time.Duration, _ bool) (string, *passgate.Session, error) {
	// Until the browser binds it to the device.
	tok, sess, err := a.s.CreateSessionWithLimits(ctx, userID, a.unbound(cookieTTL), idleTTL, maxTTL)
	if err != nil {
		return "", nil, mapStoreErr(err)
	}
	return tok, toPGSession(sess), nil
}

func (a *passgateStoreAdapter) SessionByToken(ctx context.Context, token string, _ time.Time) (*passgate.Session, error) {
	sess, _, err := a.s.SessionByToken(ctx, token)
	if err != nil {
		return nil, mapStoreErr(err)
	}
	return toPGSession(sess), nil
}

func (a *passgateStoreAdapter) SessionByID(ctx context.Context, id string, _ time.Time) (*passgate.Session, error) {
	sess, _, err := a.s.SessionByID(ctx, id)
	if err != nil {
		return nil, mapStoreErr(err)
	}
	return toPGSession(sess), nil
}

func (a *passgateStoreAdapter) SessionByDBSCID(ctx context.Context, dbscID string, _ time.Time) (*passgate.Session, error) {
	sess, _, err := a.s.SessionByDBSCID(ctx, dbscID)
	if err != nil {
		return nil, mapStoreErr(err)
	}
	return toPGSession(sess), nil
}

func (a *passgateStoreAdapter) BindSessionDBSC(ctx context.Context, sessionID, alg string, pubKeyJWK []byte, _ time.Time, cookieTTL, idleTTL time.Duration) (string, *passgate.Session, error) {
	tok, sess, err := a.s.BindSessionDBSC(ctx, sessionID, alg, pubKeyJWK, cookieTTL, idleTTL)
	if err != nil {
		return "", nil, mapStoreErr(err)
	}
	return tok, toPGSession(sess), nil
}

func (a *passgateStoreAdapter) RefreshSessionDBSC(ctx context.Context, sessionID string, _ time.Time, cookieTTL, idleTTL time.Duration) (string, *passgate.Session, error) {
	tok, sess, err := a.s.RefreshSessionDBSC(ctx, sessionID, cookieTTL, idleTTL)
	if err != nil {
		return "", nil, mapStoreErr(err)
	}
	return tok, toPGSession(sess), nil
}

func (a *passgateStoreAdapter) RotateSession(ctx context.Context, oldSessionID string, _ time.Time, cookieTTL, idleTTL time.Duration) (string, *passgate.Session, error) {
	old, _, err := a.s.SessionByID(ctx, oldSessionID)
	if err != nil {
		return "", nil, mapStoreErr(err)
	}
	if !old.DeviceBound() {
		cookieTTL = a.unbound(cookieTTL)
	}
	tok, sess, err := a.s.RotateSession(ctx, oldSessionID, cookieTTL, idleTTL)
	if err != nil {
		return "", nil, mapStoreErr(err)
	}
	return tok, toPGSession(sess), nil
}

func (a *passgateStoreAdapter) ExtendUnboundSession(ctx context.Context, sessionID string, _ time.Time, cookieTTL, idleTTL time.Duration) (time.Time, bool, error) {
	exp, ok, err := a.s.ExtendUnboundSession(ctx, sessionID, a.unbound(cookieTTL), idleTTL)
	return exp, ok, mapStoreErr(err)
}

func (a *passgateStoreAdapter) TouchSessionIdle(ctx context.Context, sessionID string, _ time.Time, idleTTL time.Duration) error {
	return mapStoreErr(a.s.TouchSessionIdle(ctx, sessionID, idleTTL))
}

func (a *passgateStoreAdapter) DeleteSession(ctx context.Context, sessionID string) error {
	return mapStoreErr(a.s.DeleteSession(ctx, sessionID))
}

func (a *passgateStoreAdapter) DeleteExpiredSessions(ctx context.Context, _ time.Time) (int, error) {
	if err := a.s.DeleteExpiredSessions(ctx); err != nil {
		return 0, mapStoreErr(err)
	}
	return 0, nil
}

func (a *passgateStoreAdapter) DeleteUserSessions(_ context.Context, _ int64) (int, error) {
	return 0, nil
}

func (a *passgateStoreAdapter) SessionsByUser(_ context.Context, _ int64, _ time.Time) ([]*passgate.Session, error) {
	return nil, nil
}

func (a *passgateStoreAdapter) SetSessionClient(_ context.Context, _, _, _ string) error {
	return nil
}

var _ passgate.Store = (*passgateStoreAdapter)(nil)

// passgateMailerAdapter sends passgate Email+OTP codes in the background using
// intergate's branded email template and live-configurable mail.Sender.
type passgateMailerAdapter struct {
	srv *Server
}

func (m *passgateMailerAdapter) SendCode(_ context.Context, code passgate.EmailCode) error {
	mailCode := g2smail.Code{
		To:      code.To,
		Code:    code.Code,
		Subject: "is your intergate sign-in code",
		Heading: "Your sign-in code",
		Intro:   "Enter this code to sign in to intergate at " + m.srv.cfg.Domain() + ".",
		TTL:     code.TTL,
		Note:    "If you did not try to sign in, you can ignore this email: nobody can sign in without the code.",
		Site:    m.srv.cfg.DashboardURL("/"),
	}
	if code.Purpose == passgate.PurposeStepUp {
		mailCode.Subject = "is your intergate confirmation code"
		mailCode.Heading = "Confirm your action"
		mailCode.Intro = "Enter this code to confirm a sensitive change on intergate at " + m.srv.cfg.Domain() + "."
		mailCode.Note = "If you did not request this confirmation, you can ignore this email and check your active sessions."
	}
	msg := mailCode.Message()
	// Send in the background so the response time does not reveal whether an email was sent.
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), emailSendDeadline)
		defer cancel()
		if err := m.srv.mailer.Send(ctx, msg); err != nil {
			m.srv.log.Error("send verification code", "to", code.To, "purpose", code.Purpose, "err", err)
		}
	}()
	return nil
}

var _ passgate.Mailer = (*passgateMailerAdapter)(nil)
