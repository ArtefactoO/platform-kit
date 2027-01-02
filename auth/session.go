package auth

import (
	"context"
	"net/http"
	"time"
)

const (
	// SessionCookie is the host-only, HttpOnly cookie carrying a session token.
	SessionCookie = "__Host-session"
	// CSRFCookie supplies the token that browser clients echo in CSRFHeader.
	CSRFCookie = "__Host-csrf"
	// CSRFHeader carries the session-bound CSRF token for unsafe requests.
	CSRFHeader = "X-CSRF-Token"
)

// SessionRecord is the server-side state for a session, indexed by its digest.
type SessionRecord struct {
	Actor     Actor
	CSRF      Digest
	ExpiresAt time.Time
}

// SessionStore persists session digests and their records. CreateSession
// inserts only if absent. RotateSession atomically checks that old is active
// at now, inserts new with the same actor and supplied CSRF and expiry, then
// removes old. GetSession and RotateSession return ErrInvalid for a missing
// or inactive digest. A failed rotation leaves both digests unchanged.
// RevokeSession invalidates the presented digest and may be idempotent.
type SessionStore interface {
	CreateSession(ctx context.Context, digest Digest, session SessionRecord) error
	GetSession(ctx context.Context, digest Digest) (SessionRecord, error)
	RotateSession(ctx context.Context, old, next, csrf Digest, now, expiresAt time.Time) error
	RevokeSession(ctx context.Context, digest Digest) error
}

// Sessions manages opaque browser sessions with a sliding TTL on renewal.
type Sessions struct {
	store SessionStore
	ttl   time.Duration
}

// NewSessions sets the lifetime for newly issued and renewed sessions.
func NewSessions(store SessionStore, ttl time.Duration) (*Sessions, error) {
	if store == nil || ttl < time.Second {
		return nil, ErrConfiguration
	}
	return &Sessions{store: store, ttl: ttl}, nil
}

// Issue creates a fresh session for a verified person. Set cookies before
// writing the HTTP response. Existing sessions are revoked separately.
func (s *Sessions) Issue(w http.ResponseWriter, r *http.Request, actor Actor) error {
	actor.Method = SessionMethod
	if !actor.Valid() {
		return ErrConfiguration
	}
	token, digest := newSecret()
	csrf, csrfDigest := newSecret()
	record := SessionRecord{Actor: actor, CSRF: csrfDigest, ExpiresAt: time.Now().Add(s.ttl)}
	if err := s.store.CreateSession(r.Context(), digest, record); err != nil {
		return storeError(err)
	}
	setSessionCookies(w, token, csrf, record.ExpiresAt)
	return nil
}

// Verify resolves an active session cookie to its actor.
func (s *Sessions) Verify(r *http.Request) (Actor, error) {
	record, err := s.verify(r)
	return record.Actor, err
}

func (s *Sessions) verify(r *http.Request) (SessionRecord, error) {
	digest, err := cookieDigest(r, SessionCookie)
	if err != nil {
		return SessionRecord{}, err
	}
	record, err := s.store.GetSession(r.Context(), digest)
	if err != nil {
		return SessionRecord{}, storeError(err)
	}
	if !time.Now().Before(record.ExpiresAt) {
		return SessionRecord{}, ErrInvalid
	}
	if record.Actor.Method != SessionMethod || !record.Actor.Valid() || record.CSRF == (Digest{}) {
		return SessionRecord{}, ErrUnavailable
	}
	return record, nil
}

// Renew rotates both cookies and extends the session. Protect this write
// operation with the application's cookie authorization and CSRF policy.
func (s *Sessions) Renew(w http.ResponseWriter, r *http.Request) error {
	old, err := cookieDigest(r, SessionCookie)
	if err != nil {
		return err
	}
	token, digest := newSecret()
	csrf, csrfDigest := newSecret()
	now := time.Now()
	expiresAt := now.Add(s.ttl)
	if err := s.store.RotateSession(r.Context(), old, digest, csrfDigest, now, expiresAt); err != nil {
		return storeError(err)
	}
	setSessionCookies(w, token, csrf, expiresAt)
	return nil
}

// Logout revokes the presented session and clears both cookies. Protect this
// write operation with the application's cookie authorization and CSRF policy.
func (s *Sessions) Logout(w http.ResponseWriter, r *http.Request) error {
	if digest, err := cookieDigest(r, SessionCookie); err == nil {
		err = storeError(s.store.RevokeSession(r.Context(), digest))
		if err == ErrUnavailable {
			return err
		}
	}
	setSessionCookies(w, "", "", time.Time{})
	return nil
}

func setSessionCookies(w http.ResponseWriter, token, csrf string, expiresAt time.Time) {
	setCookie(w, SessionCookie, token, expiresAt, true)
	setCookie(w, CSRFCookie, csrf, expiresAt, false)
}

func setCookie(w http.ResponseWriter, name, value string, expiresAt time.Time, httpOnly bool) {
	cookie := &http.Cookie{
		Name: name, Value: value, Path: "/", Expires: expiresAt,
		HttpOnly: httpOnly, Secure: true, SameSite: http.SameSiteLaxMode,
	}
	if expiresAt.IsZero() {
		cookie.Expires = time.Unix(1, 0).UTC()
		cookie.MaxAge = -1
	}
	w.Header().Set("Cache-Control", "no-store")
	http.SetCookie(w, cookie)
}

func cookieDigest(r *http.Request, name string) (Digest, error) {
	cookies := r.CookiesNamed(name)
	if len(cookies) != 1 {
		return Digest{}, ErrInvalid
	}
	return digestSecret(cookies[0].Value)
}
