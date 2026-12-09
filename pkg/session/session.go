// SPDX-License-Identifier: BUSL-1.1

// Package session is the browser and API session shared by single-account
// products: a short-lived access JWT plus a rotating refresh token, carried in
// HttpOnly, Secure, SameSite=Strict cookies.
//
// Sessions live in memory. A restart ends every session, which is the
// behaviour stem and trellis already have; a product that keeps its signing
// key across restarts still loses the refresh tokens, so nobody resumes a
// session the daemon no longer knows about.
//
// Revocation is an allow-list rather than a deny-list. An access token is
// honoured only while its session is live, so logging out, rotating away from
// a stolen refresh token or changing the password ends every token of that
// session at once, with no per-token list to grow.
//
// The account epoch from pkg/credstore is checked on every request, so a
// password change or recovery invalidates sessions even if a product forgets
// to call [Manager.RevokeAll].
//
// Two credentials sit beside the browser session, and neither adds a second
// way to authenticate. A pending second-factor token ([Manager.BeginSecondFactor])
// is opaque and accepted only by the second-factor step; it can never
// authenticate a request. A local credential ([Manager.IssueLocal]) is the
// bearer a daemon publishes for its own command line; it is a session of
// [KindLocal], verified by the same [Manager.Authenticate].
package session

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/MustardSeedNetworks/foundation/pkg/csrf"
)

const (
	// AccessTTL is how long an access token is valid. It is a constant, not a
	// knob: a leaked bearer is useful for at most this long.
	AccessTTL = 15 * time.Minute

	// MinKeyBytes is the shortest accepted signing key.
	MinKeyBytes = 32

	// maxSessions bounds memory. One operator has a handful; past this the
	// oldest session is dropped.
	maxSessions = 256

	// reuseGrace is how long a rotated-out refresh token is treated as a
	// benign race (two tabs refreshing at once) rather than theft.
	reuseGrace = 10 * time.Second

	refreshBytes = 32
	idBytes      = 16
	pendingBytes = 32
)

var (
	// ErrInvalidToken covers every reason a token is not honoured: malformed,
	// wrong signature, expired, session ended, or account epoch changed.
	ErrInvalidToken = errors.New("invalid session token")
	// ErrNoEpoch is returned when the account epoch cannot be read, so no
	// session can be proven current. Products stop authenticating.
	ErrNoEpoch = errors.New("session: account epoch unavailable")
)

// Config is the product's policy.
type Config struct {
	// Key signs access tokens (HMAC-SHA256), at least [MinKeyBytes] long. A
	// random key per start is fine; see [NewKey].
	Key []byte
	// Issuer names the product in the token ("stem").
	Issuer string
	// CookiePrefix names the cookies: "<prefix>_access" and "<prefix>_refresh".
	CookiePrefix string
	// Lifetime is the absolute life of a session from login. Refreshing never
	// extends it.
	Lifetime time.Duration
	// Epoch returns the account's current epoch (credstore.Account.Epoch). It
	// must return 0 when it cannot say, which no token matches.
	Epoch func() uint64
	// CSRF holds the per-session CSRF tokens. The session retires a token's
	// entry when the access token behind it is replaced or revoked.
	CSRF *csrf.Manager

	// Now is the clock; time.Now when nil.
	Now func() time.Time
}

func (c Config) validate() error {
	switch {
	case len(c.Key) < MinKeyBytes:
		return fmt.Errorf("session: key must be at least %d bytes", MinKeyBytes)
	case c.Issuer == "":
		return errors.New("session: issuer required")
	case c.CookiePrefix == "":
		return errors.New("session: cookie prefix required")
	case c.Lifetime <= AccessTTL:
		return errors.New("session: lifetime must exceed the access token lifetime")
	case c.Epoch == nil:
		return errors.New("session: epoch source required")
	case c.CSRF == nil:
		return errors.New("session: CSRF manager required")
	}
	return nil
}

// NewKey returns a fresh random signing key.
func NewKey() ([]byte, error) {
	key := make([]byte, MinKeyBytes)
	if _, err := rand.Read(key); err != nil {
		return nil, fmt.Errorf("session: generate key: %w", err)
	}
	return key, nil
}

// Tokens is what a login or a refresh hands back. Set them with
// [Manager.SetCookies], or return Access to an API client.
type Tokens struct {
	Access        string
	AccessExpires time.Time
	Refresh       string
	// RefreshExpires is the end of the session.
	RefreshExpires time.Time
}

// Kind is what opened a session.
type Kind uint8

const (
	// KindBrowser is a session opened by a completed login.
	KindBrowser Kind = iota + 1
	// KindLocal is the daemon's credential for its own command line.
	KindLocal
)

// claim is the kind's value in the token. A browser token carries none, so
// a token without the claim can only ever match a browser session.
func (k Kind) claim() string {
	if k == KindLocal {
		return "local"
	}
	return ""
}

// Claims is a verified access token.
type Claims struct {
	Username  string
	SessionID string
	Epoch     uint64
	Expires   time.Time
	Kind      Kind
}

type claims struct {
	jwt.RegisteredClaims

	SessionID string `json:"sid"`
	Epoch     uint64 `json:"epoch"`
	Kind      string `json:"knd,omitempty"`
}

type session struct {
	id       string
	kind     Kind
	username string
	epoch    uint64
	created  time.Time
	expires  time.Time
	// csrfKey is the CSRF session key of the newest access token.
	csrfKey string
	// current and previous are the two refresh-token hashes kept: the one
	// that may be redeemed, and the one just rotated away from.
	current   string
	previous  string
	rotatedAt time.Time
}

// Manager issues, verifies and revokes sessions. Create it with [New]; it is
// safe for concurrent use.
type Manager struct {
	cfg Config
	now func() time.Time

	mu       sync.Mutex
	sessions map[string]*session // by session id, every kind
	refresh  map[string]string   // refresh-token hash -> session id
	pending  map[string]*pending // pending second-factor token hash -> state
}

// New returns a manager with the given policy.
func New(cfg Config) (*Manager, error) {
	if err := cfg.validate(); err != nil {
		return nil, err
	}
	m := &Manager{
		cfg:      cfg,
		now:      cfg.Now,
		sessions: make(map[string]*session),
		refresh:  make(map[string]string),
		pending:  make(map[string]*pending),
	}
	if m.now == nil {
		m.now = time.Now
	}
	return m, nil
}

// Start opens a session for username after a completed login. An account with
// a second factor enrolled signs in through [Manager.BeginSecondFactor] and
// [Manager.FinishSecondFactor] instead.
func (m *Manager) Start(username string) (Tokens, error) {
	epoch := m.cfg.Epoch()
	if epoch == 0 {
		return Tokens{}, ErrNoEpoch
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.startLocked(username, epoch, m.now())
}

func (m *Manager) startLocked(username string, epoch uint64, now time.Time) (Tokens, error) {
	id, err := randomText(idBytes)
	if err != nil {
		return Tokens{}, err
	}
	s := &session{id: id, kind: KindBrowser, username: username, epoch: epoch, created: now, expires: now.Add(m.cfg.Lifetime)}
	m.sweepLocked(now)
	if m.countLocked(KindBrowser) >= maxSessions {
		m.dropOldestLocked(KindBrowser)
	}
	m.sessions[id] = s
	return m.issueLocked(s, now)
}

// Refresh redeems a refresh token for a new access token and a new refresh
// token. Each refresh token works once. Presenting one that was already
// rotated away, after the short race window, is treated as theft and ends the
// whole session.
func (m *Manager) Refresh(refreshToken string) (Tokens, error) {
	hash := hashToken(refreshToken)
	now := m.now()

	m.mu.Lock()
	defer m.mu.Unlock()
	m.sweepLocked(now)
	s := m.sessions[m.refresh[hash]]
	if s == nil {
		return Tokens{}, ErrInvalidToken
	}
	if hash != s.current {
		if now.Sub(s.rotatedAt) > reuseGrace {
			m.endLocked(s)
		}
		return Tokens{}, ErrInvalidToken
	}
	if epoch := m.cfg.Epoch(); epoch == 0 || epoch != s.epoch {
		m.endLocked(s)
		return Tokens{}, ErrInvalidToken
	}
	return m.issueLocked(s, now)
}

// issueLocked mints the token pair for s and rotates its refresh token.
func (m *Manager) issueLocked(s *session, now time.Time) (Tokens, error) {
	jti, err := randomText(idBytes)
	if err != nil {
		return Tokens{}, err
	}
	refresh, err := randomText(refreshBytes)
	if err != nil {
		return Tokens{}, err
	}
	accessExp := now.Add(AccessTTL)
	if accessExp.After(s.expires) {
		accessExp = s.expires
	}
	access, err := m.signLocked(s, jti, now, accessExp)
	if err != nil {
		return Tokens{}, err
	}

	delete(m.refresh, s.previous)
	s.previous, s.rotatedAt = s.current, now
	s.current = hashToken(refresh)
	m.refresh[s.current] = s.id

	return Tokens{Access: access, AccessExpires: accessExp, Refresh: refresh, RefreshExpires: s.expires}, nil
}

// signLocked mints s's access token and makes it the one s's CSRF entry is
// keyed to, retiring the entry of the token it replaces.
func (m *Manager) signLocked(s *session, jti string, now, expires time.Time) (string, error) {
	access, err := jwt.NewWithClaims(jwt.SigningMethodHS256, claims{
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer:    m.cfg.Issuer,
			Subject:   s.username,
			ID:        jti,
			IssuedAt:  jwt.NewNumericDate(now),
			NotBefore: jwt.NewNumericDate(now),
			ExpiresAt: jwt.NewNumericDate(expires),
		},
		SessionID: s.id,
		Epoch:     s.epoch,
		Kind:      s.kind.claim(),
	}).SignedString(m.cfg.Key)
	if err != nil {
		return "", fmt.Errorf("session: sign access token: %w", err)
	}
	if s.csrfKey != "" {
		m.cfg.CSRF.Revoke(s.csrfKey)
	}
	s.csrfKey = csrf.SessionKey(access)
	return access, nil
}

// Authenticate verifies an access token or a local credential and returns who
// it speaks for. It is the only check either passes; a pending second-factor
// token never does.
func (m *Manager) Authenticate(access string) (Claims, error) {
	c, err := m.parse(access, true)
	if err != nil {
		return Claims{}, err
	}
	epoch := m.cfg.Epoch()

	m.mu.Lock()
	defer m.mu.Unlock()
	s := m.sessions[c.SessionID]
	if s == nil || !m.now().Before(s.expires) || epoch == 0 || epoch != s.epoch ||
		c.Epoch != s.epoch || c.Subject != s.username || c.Kind != s.kind.claim() {
		return Claims{}, ErrInvalidToken
	}
	return Claims{Username: s.username, SessionID: s.id, Epoch: s.epoch, Expires: c.ExpiresAt.Time, Kind: s.kind}, nil
}

// parse verifies an access token's signature and issuer, and its lifetime
// when checkTime is set. Logout skips the lifetime so an expired token can
// still name the session to end.
func (m *Manager) parse(access string, checkTime bool) (*claims, error) {
	opts := []jwt.ParserOption{
		jwt.WithValidMethods([]string{jwt.SigningMethodHS256.Alg()}),
		jwt.WithIssuer(m.cfg.Issuer),
		jwt.WithTimeFunc(m.now),
	}
	if checkTime {
		opts = append(opts, jwt.WithExpirationRequired())
	} else {
		opts = append(opts, jwt.WithoutClaimsValidation())
	}
	c := new(claims)
	tok, err := jwt.ParseWithClaims(access, c, func(*jwt.Token) (any, error) { return m.cfg.Key, nil }, opts...)
	if err != nil || !tok.Valid {
		return nil, ErrInvalidToken
	}
	if !checkTime && c.Issuer != m.cfg.Issuer {
		return nil, ErrInvalidToken
	}
	return c, nil
}

// Revoke ends the session with the given id. Unknown ids are ignored.
func (m *Manager) Revoke(sessionID string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if s := m.sessions[sessionID]; s != nil {
		m.endLocked(s)
	}
}

// RevokeAll ends every session, local credential and pending second-factor
// step, for a password change or recovery.
func (m *Manager) RevokeAll() {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, s := range m.sessions {
		m.endLocked(s)
	}
	clear(m.pending)
}

func (m *Manager) endLocked(s *session) {
	delete(m.sessions, s.id)
	if s.current != "" {
		delete(m.refresh, s.current)
		delete(m.refresh, s.previous)
	}
	if s.csrfKey != "" {
		m.cfg.CSRF.Revoke(s.csrfKey)
	}
}

func (m *Manager) sweepLocked(now time.Time) {
	for _, s := range m.sessions {
		if !now.Before(s.expires) {
			m.endLocked(s)
		}
	}
}

// countLocked and dropOldestLocked work per kind, so browser logins never
// evict the local credential and a republished local credential never
// evicts a browser.
func (m *Manager) countLocked(kind Kind) int {
	n := 0
	for _, s := range m.sessions {
		if s.kind == kind {
			n++
		}
	}
	return n
}

func (m *Manager) dropOldestLocked(kind Kind) {
	var oldest *session
	for _, s := range m.sessions {
		if s.kind == kind && (oldest == nil || s.created.Before(oldest.created)) {
			oldest = s
		}
	}
	if oldest != nil {
		m.endLocked(oldest)
	}
}

func hashToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

func randomText(n int) (string, error) {
	raw := make([]byte, n)
	if _, err := rand.Read(raw); err != nil {
		return "", fmt.Errorf("session: random: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(raw), nil
}
