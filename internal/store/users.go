package store

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"errors"
	"strings"
	"time"
)

// User is an account, identified by a verified email address. Users sign in
// with a code sent to that address, a passkey, or a linked OAuth identity.
type User struct {
	ID         int64
	Email      string
	Name       string
	AvatarURL  string
	WebAuthnID []byte
	Disabled   bool
	// Added is set for accounts an administrator added: they may sign in
	// whatever auth.allowed_* says. Role is the one given from the
	// dashboard; auth.admins makes owners whatever it says.
	Added  bool
	Role   Role
	Limits UserLimits
	// CanInvite lets a user share their private subdomains with other
	// accounts; admins and owners always may.
	CanInvite   bool
	CreatedAt   time.Time
	LastLoginAt time.Time
}

// Role is what a user may do. Admins manage every subdomain and account but
// owners'; owners manage everything.
type Role string

const (
	RoleUser  Role = "user"
	RoleAdmin Role = "admin"
	RoleOwner Role = "owner"
)

// Valid reports whether r is a known role.
func (r Role) Valid() bool { return r == RoleUser || r == RoleAdmin || r == RoleOwner }

// DisplayName is the best human-readable name for the user.
func (u *User) DisplayName() string {
	if u.Name != "" {
		return u.Name
	}
	return u.Email
}

// Identity is what an OAuth provider tells us about a user.
type Identity struct {
	Provider  string
	Subject   string
	Email     string
	Name      string
	Username  string
	AvatarURL string
}

// UserLimits are what an administrator set for a user. A nil count means
// the configuration's; empty PortRanges, all of tcp.ports.
type UserLimits struct {
	Subdomains *int
	Ports      *int
	// PortRanges is the canonical text of the ranges, like
	// "30100-30109,30200-30299".
	PortRanges string
}

const userColumns = `id, email, name, avatar_url, webauthn_id, disabled, added, role, max_subdomains, max_ports, port_ranges, can_invite, created_at, last_login_at`

func intPtr(v sql.NullInt64) *int {
	if !v.Valid {
		return nil
	}
	n := int(v.Int64)
	return &n
}

type scanner interface{ Scan(dest ...any) error }

func scanUser(row scanner) (*User, error) {
	var u User
	var created, lastLogin int64
	var maxSub, maxPorts sql.NullInt64
	if err := row.Scan(&u.ID, &u.Email, &u.Name, &u.AvatarURL, &u.WebAuthnID, &u.Disabled, &u.Added, &u.Role, &maxSub, &maxPorts, &u.Limits.PortRanges, &u.CanInvite, &created, &lastLogin); err != nil {
		return nil, notFound(err)
	}
	u.Limits.Subdomains, u.Limits.Ports = intPtr(maxSub), intPtr(maxPorts)
	u.CreatedAt, u.LastLoginAt = fromUnix(created), fromUnix(lastLogin)
	return &u, nil
}

// NormalizeEmail lowercases and trims an email address.
func NormalizeEmail(email string) string { return strings.ToLower(strings.TrimSpace(email)) }

func newWebAuthnID() []byte {
	b := make([]byte, 32)
	rand.Read(b)
	return b
}

type execer interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

func (s *Store) createUser(ctx context.Context, db execer, email, name, avatar string) (*User, error) {
	u, err := scanUser(db.QueryRowContext(ctx, `
		INSERT INTO users (email, name, avatar_url, webauthn_id, created_at) VALUES (?, ?, ?, ?, ?)
		RETURNING `+userColumns,
		NormalizeEmail(email), name, avatar, newWebAuthnID(), unix(s.now())))
	if isUniqueViolation(err) {
		return nil, ErrConflict
	}
	return u, err
}

// CreateUser adds an account for a (verified) email address. It returns
// ErrConflict if one exists.
func (s *Store) CreateUser(ctx context.Context, email, name string) (*User, error) {
	return s.createUser(ctx, s.db, email, name, "")
}

// EnsureUser returns the account for email, creating it if needed.
func (s *Store) EnsureUser(ctx context.Context, email string) (*User, error) {
	u, err := s.UserByEmail(ctx, email)
	if errors.Is(err, ErrNotFound) {
		u, err = s.CreateUser(ctx, email, "")
		if errors.Is(err, ErrConflict) {
			return s.UserByEmail(ctx, email)
		}
	}
	return u, err
}

// UserByID returns a user.
func (s *Store) UserByID(ctx context.Context, id int64) (*User, error) {
	return scanUser(s.db.QueryRowContext(ctx, `SELECT `+userColumns+` FROM users WHERE id = ?`, id))
}

// UserByEmail returns the user with this email address.
func (s *Store) UserByEmail(ctx context.Context, email string) (*User, error) {
	return scanUser(s.db.QueryRowContext(ctx, `SELECT `+userColumns+` FROM users WHERE email = ?`, NormalizeEmail(email)))
}

// UserByWebAuthnID returns the user with this WebAuthn user handle.
func (s *Store) UserByWebAuthnID(ctx context.Context, id []byte) (*User, error) {
	return scanUser(s.db.QueryRowContext(ctx, `SELECT `+userColumns+` FROM users WHERE webauthn_id = ?`, id))
}

// LoginOAuth returns the user for an OAuth identity. A new identity is
// linked to the account with the same (verified) email, or to a new one.
func (s *Store) LoginOAuth(ctx context.Context, id Identity) (*User, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	var userID int64
	err = tx.QueryRowContext(ctx, `SELECT user_id FROM identities WHERE provider = ? AND subject = ?`, id.Provider, id.Subject).Scan(&userID)
	switch {
	case err == nil:
		if _, err := tx.ExecContext(ctx, `UPDATE identities SET username = ? WHERE provider = ? AND subject = ?`, id.Username, id.Provider, id.Subject); err != nil {
			return nil, err
		}
	case errors.Is(err, sql.ErrNoRows):
		u, err := scanUser(tx.QueryRowContext(ctx, `SELECT `+userColumns+` FROM users WHERE email = ?`, NormalizeEmail(id.Email)))
		if errors.Is(err, ErrNotFound) {
			u, err = s.createUser(ctx, tx, id.Email, id.Name, id.AvatarURL)
		}
		if err != nil {
			return nil, err
		}
		userID = u.ID
		if _, err := tx.ExecContext(ctx, `INSERT INTO identities (provider, subject, user_id, username, created_at) VALUES (?, ?, ?, ?, ?)`,
			id.Provider, id.Subject, userID, id.Username, unix(s.now())); err != nil {
			return nil, err
		}
	default:
		return nil, err
	}
	// Fill in profile details the user doesn't have yet.
	if _, err := tx.ExecContext(ctx, `
		UPDATE users SET
			name = CASE WHEN name = '' THEN ? ELSE name END,
			avatar_url = CASE WHEN ? != '' THEN ? ELSE avatar_url END
		WHERE id = ?`, id.Name, id.AvatarURL, id.AvatarURL, userID); err != nil {
		return nil, err
	}
	u, err := scanUser(tx.QueryRowContext(ctx, `SELECT `+userColumns+` FROM users WHERE id = ?`, userID))
	if err != nil {
		return nil, err
	}
	return u, tx.Commit()
}

// UserSummary is a user plus counts for the admin views.
type UserSummary struct {
	User
	Subdomains int
	Ports      int
	Passkeys   int
	Providers  string
}

// ListUsers returns every user, most recently active first.
func (s *Store) ListUsers(ctx context.Context) ([]UserSummary, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT `+userColumns+`,
			(SELECT COUNT(*) FROM subdomains d WHERE d.user_id = users.id),
			(SELECT COUNT(*) FROM tcp_ports t JOIN subdomains d ON d.id = t.subdomain_id WHERE d.user_id = users.id),
			(SELECT COUNT(*) FROM passkeys p WHERE p.user_id = users.id),
			COALESCE((SELECT GROUP_CONCAT(provider, ', ') FROM identities i WHERE i.user_id = users.id), '')
		FROM users ORDER BY last_login_at DESC, id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []UserSummary
	for rows.Next() {
		var us UserSummary
		var created, lastLogin int64
		var maxSub, maxPorts sql.NullInt64
		if err := rows.Scan(&us.ID, &us.Email, &us.Name, &us.AvatarURL, &us.WebAuthnID, &us.Disabled, &us.Added, &us.Role, &maxSub, &maxPorts, &us.Limits.PortRanges, &us.CanInvite, &created, &lastLogin,
			&us.Subdomains, &us.Ports, &us.Passkeys, &us.Providers); err != nil {
			return nil, err
		}
		us.Limits.Subdomains, us.Limits.Ports = intPtr(maxSub), intPtr(maxPorts)
		us.CreatedAt, us.LastLoginAt = fromUnix(created), fromUnix(lastLogin)
		out = append(out, us)
	}
	return out, rows.Err()
}

// TouchLogin records a successful sign-in.
func (s *Store) TouchLogin(ctx context.Context, userID int64) error {
	_, err := s.db.ExecContext(ctx, `UPDATE users SET last_login_at = ? WHERE id = ?`, unix(s.now()), userID)
	return err
}

// SetUserDisabled blocks or unblocks a user. Disabling also ends their
// sessions.
func (s *Store) SetUserDisabled(ctx context.Context, id int64, disabled bool) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	res, err := tx.ExecContext(ctx, `UPDATE users SET disabled = ? WHERE id = ?`, disabled, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	if disabled {
		if _, err := tx.ExecContext(ctx, `DELETE FROM sessions WHERE user_id = ?`, id); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// DeleteUser removes an account with everything it owns: subdomains and
// their keys, passkeys, linked identities and sessions.
func (s *Store) DeleteUser(ctx context.Context, id int64) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM users WHERE id = ?`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// HasManagers reports whether an enabled account is an owner or an admin.
func (s *Store) HasManagers(ctx context.Context) (bool, error) {
	var ok bool
	err := s.db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM users WHERE role IN (?, ?) AND disabled = 0)`, RoleOwner, RoleAdmin).Scan(&ok)
	return ok, err
}

// SetUserAdded records that an administrator added the user, which lets
// them sign in whatever auth.allowed_* says.
func (s *Store) SetUserAdded(ctx context.Context, id int64) error {
	return s.setUser(ctx, id, "added", true)
}

// SetUserRole changes a user's role. auth.admins still makes its addresses
// owners whatever it is.
func (s *Store) SetUserRole(ctx context.Context, id int64, role Role) error {
	return s.setUser(ctx, id, "role", role)
}

// SetUserCanInvite lets a user share their private subdomains, or stops
// them.
func (s *Store) SetUserCanInvite(ctx context.Context, id int64, can bool) error {
	return s.setUser(ctx, id, "can_invite", can)
}

// SetUserLimits saves the limits an administrator set for a user.
func (s *Store) SetUserLimits(ctx context.Context, id int64, l UserLimits) error {
	res, err := s.db.ExecContext(ctx, `UPDATE users SET max_subdomains = ?, max_ports = ?, port_ranges = ? WHERE id = ?`,
		nullInt(l.Subdomains), nullInt(l.Ports), l.PortRanges, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

func nullInt(p *int) sql.NullInt64 {
	if p == nil {
		return sql.NullInt64{}
	}
	return sql.NullInt64{Int64: int64(*p), Valid: true}
}

func (s *Store) setUser(ctx context.Context, id int64, column string, v any) error {
	res, err := s.db.ExecContext(ctx, `UPDATE users SET `+column+` = ? WHERE id = ?`, v, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// Passkey is a WebAuthn credential. Credential holds the library's
// serialized credential record; the store treats it as opaque.
type Passkey struct {
	ID           int64
	UserID       int64
	CredentialID []byte
	Name         string
	Credential   []byte
	CreatedAt    time.Time
	LastUsedAt   time.Time
	// AddedFrom and UsedFrom are the browser and system it was added from,
	// and last used from: "Chrome on macOS", or "" when unknown.
	AddedFrom string
	UsedFrom  string
}

// AddPasskey stores a new credential for a user, added from the browser
// and system addedFrom.
func (s *Store) AddPasskey(ctx context.Context, userID int64, name string, credentialID, credential []byte, addedFrom string) (*Passkey, error) {
	p := &Passkey{UserID: userID, CredentialID: credentialID, Name: name, Credential: credential, CreatedAt: s.now().Truncate(time.Second), AddedFrom: addedFrom}
	err := s.db.QueryRowContext(ctx, `
		INSERT INTO passkeys (user_id, credential_id, name, credential, created_at, added_from) VALUES (?, ?, ?, ?, ?, ?) RETURNING id`,
		userID, credentialID, name, credential, unix(p.CreatedAt), addedFrom).Scan(&p.ID)
	if isUniqueViolation(err) {
		return nil, ErrConflict
	}
	if err != nil {
		return nil, err
	}
	return p, nil
}

// PasskeysByUser lists a user's passkeys, oldest first.
func (s *Store) PasskeysByUser(ctx context.Context, userID int64) ([]*Passkey, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, user_id, credential_id, name, credential, created_at, last_used_at, added_from, used_from
		FROM passkeys WHERE user_id = ? ORDER BY created_at, id`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Passkey
	for rows.Next() {
		var p Passkey
		var created, used int64
		if err := rows.Scan(&p.ID, &p.UserID, &p.CredentialID, &p.Name, &p.Credential, &created, &used, &p.AddedFrom, &p.UsedFrom); err != nil {
			return nil, err
		}
		p.CreatedAt, p.LastUsedAt = fromUnix(created), fromUnix(used)
		out = append(out, &p)
	}
	return out, rows.Err()
}

// UpdatePasskeyUse stores the credential record after a successful
// sign-in (it carries the authenticator's signature counter), from the
// browser and system usedFrom.
func (s *Store) UpdatePasskeyUse(ctx context.Context, credentialID, credential []byte, usedFrom string) error {
	_, err := s.db.ExecContext(ctx, `UPDATE passkeys SET credential = ?, last_used_at = ?, used_from = ? WHERE credential_id = ?`,
		credential, unix(s.now()), usedFrom, credentialID)
	return err
}

// RenamePasskey changes the name of one of a user's passkeys.
func (s *Store) RenamePasskey(ctx context.Context, userID, id int64, name string) error {
	res, err := s.db.ExecContext(ctx, `UPDATE passkeys SET name = ? WHERE id = ? AND user_id = ?`, name, id, userID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// DeletePasskey removes one of a user's passkeys.
func (s *Store) DeletePasskey(ctx context.Context, userID, id int64) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM passkeys WHERE id = ? AND user_id = ?`, id, userID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// Session is a signed-in browser.
type Session struct {
	ID                string
	UserID            int64
	CSRFToken         string
	CreatedAt         time.Time
	ExpiresAt         time.Time // short-lived cookie expiry
	IdleExpiresAt     time.Time // sliding inactivity expiry
	AbsoluteExpiresAt time.Time // hard absolute expiry from sign-in
	DBSCID            string    // DBSC session_identifier, empty if unbound
	DBSCPublicKey     []byte    // JWK JSON of bound device key, nil if unbound
	DBSCAlg           string    // JWS alg ("ES256" or "RS256")
	// PrevTokenUsed is true when SessionByToken matched the short overlap
	// window for a just-rotated DBSC token rather than the current token.
	PrevTokenUsed bool
}

// dbscRotationGrace is how long the previous cookie token remains accepted
// after a background DBSC bind or refresh so concurrent in-flight browser
// requests do not trigger spurious 401s or clear the freshly issued cookie.
const dbscRotationGrace = 30 * time.Second

// DeviceBound reports whether this session is bound to a DBSC device key.
func (s *Session) DeviceBound() bool { return s.DBSCID != "" && len(s.DBSCPublicKey) > 0 }

func randomToken(n int) string {
	b := make([]byte, n)
	rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

func hashToken(token string) []byte {
	h := sha256.Sum256([]byte(token))
	return h[:]
}

func clampTime(t, limit time.Time) time.Time {
	if t.After(limit) {
		return limit
	}
	return t
}

// CreateSession starts a session with a single lifetime for cookie, idle
// and absolute expiration. Only a hash of the token is stored.
func (s *Store) CreateSession(ctx context.Context, userID int64, ttl time.Duration) (string, *Session, error) {
	return s.CreateSessionWithLimits(ctx, userID, ttl, ttl, ttl)
}

// CreateSessionWithLimits starts a session with a short-lived cookie TTL,
// an inactivity TTL and an absolute maximum lifetime. Only a hash of the
// token is stored.
func (s *Store) CreateSessionWithLimits(ctx context.Context, userID int64, cookieTTL, idleTTL, maxTTL time.Duration) (string, *Session, error) {
	now := s.now().Truncate(time.Second)
	absExp := now.Add(maxTTL)
	idleExp := clampTime(now.Add(idleTTL), absExp)
	cookieExp := clampTime(now.Add(cookieTTL), idleExp)

	token := randomToken(32)
	sess := &Session{
		ID:                randomToken(16),
		UserID:            userID,
		CSRFToken:         randomToken(32),
		CreatedAt:         now,
		ExpiresAt:         cookieExp,
		IdleExpiresAt:     idleExp,
		AbsoluteExpiresAt: absExp,
	}
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO sessions (id, token_hash, user_id, csrf_token, created_at, expires_at, idle_expires_at, absolute_expires_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		sess.ID, hashToken(token), userID, sess.CSRFToken,
		unix(sess.CreatedAt), unix(sess.ExpiresAt), unix(sess.IdleExpiresAt), unix(sess.AbsoluteExpiresAt))
	if err != nil {
		return "", nil, err
	}
	if err := s.TouchLogin(ctx, userID); err != nil {
		return "", nil, err
	}
	return token, sess, nil
}

const sessionUserQuery = `
	SELECT s.id, s.user_id, s.csrf_token, s.created_at, s.expires_at,
		s.idle_expires_at, s.absolute_expires_at, s.dbsc_id, s.dbsc_public_key, s.dbsc_alg,
		u.id, u.email, u.name, u.avatar_url, u.webauthn_id, u.disabled, u.added, u.role,
		u.max_subdomains, u.max_ports, u.port_ranges, u.can_invite, u.created_at, u.last_login_at
	FROM sessions s JOIN users u ON u.id = s.user_id `

func (s *Store) scanSessionUserRaw(row scanner) (*Session, *User, error) {
	var sess Session
	var u User
	var sCreated, sExpires, sIdle, sAbs, uCreated, uLogin int64
	var dbscID sql.NullString
	var maxSub, maxPorts sql.NullInt64
	if err := row.Scan(&sess.ID, &sess.UserID, &sess.CSRFToken, &sCreated, &sExpires,
		&sIdle, &sAbs, &dbscID, &sess.DBSCPublicKey, &sess.DBSCAlg,
		&u.ID, &u.Email, &u.Name, &u.AvatarURL, &u.WebAuthnID, &u.Disabled, &u.Added, &u.Role,
		&maxSub, &maxPorts, &u.Limits.PortRanges, &u.CanInvite, &uCreated, &uLogin); err != nil {
		return nil, nil, notFound(err)
	}
	u.Limits.Subdomains, u.Limits.Ports = intPtr(maxSub), intPtr(maxPorts)
	sess.CreatedAt, sess.ExpiresAt = fromUnix(sCreated), fromUnix(sExpires)
	if sIdle == 0 {
		sess.IdleExpiresAt = sess.ExpiresAt
	} else {
		sess.IdleExpiresAt = fromUnix(sIdle)
	}
	if sAbs == 0 {
		sess.AbsoluteExpiresAt = sess.ExpiresAt
	} else {
		sess.AbsoluteExpiresAt = fromUnix(sAbs)
	}
	if dbscID.Valid {
		sess.DBSCID = dbscID.String
	}
	u.CreatedAt, u.LastLoginAt = fromUnix(uCreated), fromUnix(uLogin)
	return &sess, &u, nil
}

// SessionByToken looks up a live session by its short-lived cookie token,
// also accepting the previous token during the brief DBSC rotation grace
// window so in-flight requests are not rejected mid-rotation.
func (s *Store) SessionByToken(ctx context.Context, token string) (*Session, *User, error) {
	h := hashToken(token)
	now := s.now()
	sess, u, err := s.scanSessionUserRaw(s.db.QueryRowContext(ctx, sessionUserQuery+`WHERE s.token_hash = ?`, h))
	if err == nil {
		if !now.Before(sess.ExpiresAt) || !now.Before(sess.IdleExpiresAt) || !now.Before(sess.AbsoluteExpiresAt) || u.Disabled {
			return nil, nil, ErrNotFound
		}
		return sess, u, nil
	}
	if !errors.Is(err, ErrNotFound) {
		return nil, nil, err
	}
	sess, u, err = s.scanSessionUserRaw(s.db.QueryRowContext(ctx, sessionUserQuery+`WHERE s.prev_token_hash = ? AND s.prev_token_expires_at > ?`, h, unix(now)))
	if err != nil {
		return nil, nil, err
	}
	if !now.Before(sess.IdleExpiresAt) || !now.Before(sess.AbsoluteExpiresAt) || u.Disabled {
		return nil, nil, ErrNotFound
	}
	sess.PrevTokenUsed = true
	return sess, u, nil
}

// SessionByID looks up a live session by its public ID (for tunnel access
// cookies). Unbound sessions also enforce their short cookie expiration;
// DBSC-bound sessions stay valid within their idle and absolute ceilings
// while the tunnel's own short-lived access cookie is valid.
func (s *Store) SessionByID(ctx context.Context, id string) (*Session, *User, error) {
	sess, u, err := s.scanSessionUserRaw(s.db.QueryRowContext(ctx, sessionUserQuery+`WHERE s.id = ?`, id))
	if err != nil {
		return nil, nil, err
	}
	now := s.now()
	if !now.Before(sess.IdleExpiresAt) || !now.Before(sess.AbsoluteExpiresAt) || u.Disabled {
		return nil, nil, ErrNotFound
	}
	if !sess.DeviceBound() && !now.Before(sess.ExpiresAt) {
		return nil, nil, ErrNotFound
	}
	return sess, u, nil
}

// SessionByDBSCID looks up a DBSC-bound session by its DBSC session
// identifier. It succeeds even after the short-lived cookie expired, as
// long as the session is within its idle and absolute limits and the user
// is enabled.
func (s *Store) SessionByDBSCID(ctx context.Context, dbscID string) (*Session, *User, error) {
	if dbscID == "" {
		return nil, nil, ErrNotFound
	}
	sess, u, err := s.scanSessionUserRaw(s.db.QueryRowContext(ctx, sessionUserQuery+`WHERE s.dbsc_id = ?`, dbscID))
	if err != nil {
		return nil, nil, err
	}
	now := s.now()
	if !sess.DeviceBound() || !now.Before(sess.IdleExpiresAt) || !now.Before(sess.AbsoluteExpiresAt) || u.Disabled {
		return nil, nil, ErrNotFound
	}
	return sess, u, nil
}

// BindSessionDBSC binds a device public key to an existing unbound session,
// rotates its cookie token with a fresh short TTL, and assigns a DBSC
// session identifier. The previous token stays valid for dbscRotationGrace
// (never past its original expiry) so requests already in flight right
// after login do not fail with 401.
func (s *Store) BindSessionDBSC(ctx context.Context, id, alg string, pubKey []byte, cookieTTL, idleTTL time.Duration) (string, *Session, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return "", nil, err
	}
	defer tx.Rollback()

	sess, u, err := s.scanSessionUserRaw(tx.QueryRowContext(ctx, sessionUserQuery+`WHERE s.id = ?`, id))
	if err != nil {
		return "", nil, err
	}
	now := s.now().Truncate(time.Second)
	if u.Disabled || !now.Before(sess.ExpiresAt) || !now.Before(sess.IdleExpiresAt) || !now.Before(sess.AbsoluteExpiresAt) {
		return "", nil, ErrNotFound
	}
	if sess.DeviceBound() {
		return "", nil, ErrConflict
	}

	newToken := randomToken(32)
	dbscID := randomToken(16)
	idleExp := clampTime(now.Add(idleTTL), sess.AbsoluteExpiresAt)
	cookieExp := clampTime(now.Add(cookieTTL), idleExp)
	prevExp := clampTime(now.Add(dbscRotationGrace), clampTime(sess.ExpiresAt, idleExp))

	res, err := tx.ExecContext(ctx, `
		UPDATE sessions
		SET prev_token_hash = token_hash, prev_token_expires_at = ?,
		    token_hash = ?, expires_at = ?, idle_expires_at = ?, dbsc_id = ?, dbsc_public_key = ?, dbsc_alg = ?
		WHERE id = ? AND dbsc_public_key IS NULL`,
		unix(prevExp), hashToken(newToken), unix(cookieExp), unix(idleExp), dbscID, pubKey, alg, id)
	if err != nil {
		return "", nil, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return "", nil, ErrConflict
	}
	if err := tx.Commit(); err != nil {
		return "", nil, err
	}
	sess.ExpiresAt = cookieExp
	sess.IdleExpiresAt = idleExp
	sess.DBSCID = dbscID
	sess.DBSCPublicKey = append([]byte(nil), pubKey...)
	sess.DBSCAlg = alg
	return newToken, sess, nil
}

// RefreshSessionDBSC issues a fresh short-lived cookie token for a
// DBSC-bound session after proof-of-possession verification, extending the
// idle window up to the absolute expiration. When refreshing proactively
// (before the previous cookie expired), the previous token remains valid
// for dbscRotationGrace so concurrent in-flight requests are not disrupted.
func (s *Store) RefreshSessionDBSC(ctx context.Context, id string, cookieTTL, idleTTL time.Duration) (string, *Session, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return "", nil, err
	}
	defer tx.Rollback()

	sess, u, err := s.scanSessionUserRaw(tx.QueryRowContext(ctx, sessionUserQuery+`WHERE s.id = ?`, id))
	if err != nil {
		return "", nil, err
	}
	now := s.now().Truncate(time.Second)
	if !sess.DeviceBound() || u.Disabled || !now.Before(sess.IdleExpiresAt) || !now.Before(sess.AbsoluteExpiresAt) {
		return "", nil, ErrNotFound
	}

	newToken := randomToken(32)
	idleExp := clampTime(now.Add(idleTTL), sess.AbsoluteExpiresAt)
	cookieExp := clampTime(now.Add(cookieTTL), idleExp)

	var res sql.Result
	if now.Before(sess.ExpiresAt) {
		prevExp := clampTime(now.Add(dbscRotationGrace), clampTime(sess.ExpiresAt, idleExp))
		res, err = tx.ExecContext(ctx, `
			UPDATE sessions
			SET prev_token_hash = token_hash, prev_token_expires_at = ?,
			    token_hash = ?, expires_at = ?, idle_expires_at = ?
			WHERE id = ? AND dbsc_public_key IS NOT NULL`,
			unix(prevExp), hashToken(newToken), unix(cookieExp), unix(idleExp), id)
	} else {
		res, err = tx.ExecContext(ctx, `
			UPDATE sessions
			SET prev_token_hash = NULL, prev_token_expires_at = 0,
			    token_hash = ?, expires_at = ?, idle_expires_at = ?
			WHERE id = ? AND dbsc_public_key IS NOT NULL`,
			hashToken(newToken), unix(cookieExp), unix(idleExp), id)
	}
	if err != nil {
		return "", nil, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return "", nil, ErrNotFound
	}
	if err := tx.Commit(); err != nil {
		return "", nil, err
	}
	sess.ExpiresAt = cookieExp
	sess.IdleExpiresAt = idleExp
	return newToken, sess, nil
}

// RotateSession replaces a live session's ID, cookie token and CSRF token
// (e.g. on privilege elevation / passkey step-up), preserving its absolute
// expiration and any DBSC device binding. Any previous-token overlap is
// cleared immediately on privilege elevation.
func (s *Store) RotateSession(ctx context.Context, oldID string, cookieTTL, idleTTL time.Duration) (string, *Session, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return "", nil, err
	}
	defer tx.Rollback()

	sess, u, err := s.scanSessionUserRaw(tx.QueryRowContext(ctx, sessionUserQuery+`WHERE s.id = ?`, oldID))
	if err != nil {
		return "", nil, err
	}
	now := s.now().Truncate(time.Second)
	if u.Disabled || !now.Before(sess.ExpiresAt) || !now.Before(sess.IdleExpiresAt) || !now.Before(sess.AbsoluteExpiresAt) {
		return "", nil, ErrNotFound
	}

	newID := randomToken(16)
	newToken := randomToken(32)
	newCSRF := randomToken(32)
	idleExp := clampTime(now.Add(idleTTL), sess.AbsoluteExpiresAt)
	cookieExp := clampTime(now.Add(cookieTTL), idleExp)

	res, err := tx.ExecContext(ctx, `
		UPDATE sessions
		SET id = ?, token_hash = ?, prev_token_hash = NULL, prev_token_expires_at = 0,
		    csrf_token = ?, expires_at = ?, idle_expires_at = ?
		WHERE id = ?`,
		newID, hashToken(newToken), newCSRF, unix(cookieExp), unix(idleExp), oldID)
	if err != nil {
		return "", nil, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return "", nil, ErrNotFound
	}
	if err := tx.Commit(); err != nil {
		return "", nil, err
	}
	sess.ID = newID
	sess.CSRFToken = newCSRF
	sess.ExpiresAt = cookieExp
	sess.IdleExpiresAt = idleExp
	return newToken, sess, nil
}

// ExtendUnboundSession slides both the short-lived cookie expiry and the
// inactivity deadline of an active non-DBSC session (never past its
// absolute expiration). DBSC-bound sessions are never modified here; they
// only extend their short cookie via cryptographic proof in RefreshSessionDBSC.
func (s *Store) ExtendUnboundSession(ctx context.Context, id string, cookieTTL, idleTTL time.Duration) (time.Time, bool, error) {
	now := s.now().Truncate(time.Second)
	nowU := unix(now)
	newIdle := unix(now.Add(idleTTL))
	newCookie := unix(now.Add(cookieTTL))
	var outExp int64
	err := s.db.QueryRowContext(ctx, `
		UPDATE sessions
		SET idle_expires_at = CASE WHEN ? < absolute_expires_at THEN ? ELSE absolute_expires_at END,
		    expires_at = CASE
		        WHEN ? < (CASE WHEN ? < absolute_expires_at THEN ? ELSE absolute_expires_at END) THEN ?
		        ELSE (CASE WHEN ? < absolute_expires_at THEN ? ELSE absolute_expires_at END)
		    END
		WHERE id = ? AND dbsc_public_key IS NULL
		  AND expires_at > ? AND idle_expires_at > ? AND absolute_expires_at > ?
		RETURNING expires_at`,
		newIdle, newIdle,
		newCookie, newIdle, newIdle, newCookie, newIdle, newIdle,
		id, nowU, nowU, nowU,
	).Scan(&outExp)
	if errors.Is(err, sql.ErrNoRows) {
		return time.Time{}, false, nil
	}
	if err != nil {
		return time.Time{}, false, err
	}
	return fromUnix(outExp), true, nil
}

// CapUnboundSessions leaves the sessions that are not bound to their device
// at most ttl from now, for when their lifetime is made shorter.
func (s *Store) CapUnboundSessions(ctx context.Context, ttl time.Duration) error {
	limit := unix(s.now().Truncate(time.Second).Add(ttl))
	_, err := s.db.ExecContext(ctx, `
		UPDATE sessions SET expires_at = ?
		WHERE dbsc_public_key IS NULL AND expires_at > ?`, limit, limit)
	return err
}

// TouchSessionIdle slides a session's inactivity deadline up to its
// absolute expiration, without extending its short-lived cookie expiry.
func (s *Store) TouchSessionIdle(ctx context.Context, id string, idleTTL time.Duration) error {
	now := s.now().Truncate(time.Second)
	newIdle := unix(now.Add(idleTTL))
	_, err := s.db.ExecContext(ctx, `
		UPDATE sessions
		SET idle_expires_at = CASE WHEN ? < absolute_expires_at THEN ? ELSE absolute_expires_at END
		WHERE id = ? AND idle_expires_at > ? AND absolute_expires_at > ?`,
		newIdle, newIdle, id, unix(now), unix(now))
	return err
}

// DeleteSession ends a session and removes any associated DBSC public key.
func (s *Store) DeleteSession(ctx context.Context, id string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM sessions WHERE id = ?`, id)
	return err
}

// DeleteExpiredSessions removes sessions past their absolute or idle
// expiry, and unbound sessions past their short cookie expiry.
func (s *Store) DeleteExpiredSessions(ctx context.Context) error {
	now := unix(s.now())
	_, err := s.db.ExecContext(ctx, `
		DELETE FROM sessions
		WHERE (absolute_expires_at > 0 AND absolute_expires_at <= ?)
		   OR (idle_expires_at > 0 AND idle_expires_at <= ?)
		   OR (dbsc_public_key IS NULL AND expires_at <= ?)`,
		now, now, now)
	return err
}
