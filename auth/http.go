package auth

import (
	"context"
	"crypto/subtle"
	"errors"
	"net/http"
	"net/url"
	"strings"

	"github.com/ArtefactoO/platform-kit/problem"
)

// Policy evaluates application-specific permissions. A false result denies
// access, and an error means the policy could not be evaluated.
type Policy func(r *http.Request, actor Actor) (bool, error)

// Authenticator enforces a policy after credential and browser verification.
type Authenticator struct {
	sessions *Sessions
	keys     *APIKeys
	origin   string
}

// NewAuthenticator accepts either or both credential methods. Cookie sessions
// require one exact HTTPS Origin in browser-serialized form, without a path.
func NewAuthenticator(sessions *Sessions, keys *APIKeys, origin string) (*Authenticator, error) {
	if sessions == nil && keys == nil {
		return nil, ErrConfiguration
	}
	if sessions != nil && !validOrigin(origin) {
		return nil, ErrConfiguration
	}
	return &Authenticator{sessions: sessions, keys: keys, origin: origin}, nil
}

// Require authenticates a request, verifies unsafe cookie requests, and
// evaluates policy before calling next. A nil policy denies access.
func (a *Authenticator) Require(policy Policy, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		actor, err := a.authenticate(r)
		switch {
		case errors.Is(err, ErrInvalid):
			if a.keys != nil {
				w.Header().Set("WWW-Authenticate", "Bearer")
			}
			problem.Write(w, r, problem.New(http.StatusUnauthorized, "", ""))
			return
		case errors.Is(err, errCSRF):
			problem.Write(w, r, problem.New(http.StatusForbidden, "csrf_rejected", ""))
			return
		case err != nil:
			problem.Write(w, r, problem.New(http.StatusServiceUnavailable, "", ""))
			return
		}
		authed := r.WithContext(context.WithValue(r.Context(), actorKey{}, actor))
		if policy != nil {
			allowed, err := policy(authed, actor)
			if err != nil {
				problem.Write(w, r, problem.New(http.StatusServiceUnavailable, "", ""))
				return
			}
			if allowed {
				// A downstream ServeMux sets Pattern on the context copy.
				defer func() { r.Pattern = authed.Pattern }()
				next.ServeHTTP(w, authed)
				return
			}
		}
		problem.Write(w, r, problem.New(http.StatusForbidden, "", ""))
	})
}

var errCSRF = errors.New("auth: CSRF rejected")

func (a *Authenticator) authenticate(r *http.Request) (Actor, error) {
	headers := r.Header.Values("Authorization")
	if len(headers) != 0 {
		if len(headers) != 1 || a.keys == nil {
			return Actor{}, ErrInvalid
		}
		scheme, token, ok := strings.Cut(headers[0], " ")
		if !ok || !strings.EqualFold(scheme, "Bearer") {
			return Actor{}, ErrInvalid
		}
		return a.keys.Verify(r.Context(), strings.TrimLeft(token, " "))
	}
	if a.sessions == nil {
		return Actor{}, ErrInvalid
	}
	session, err := a.sessions.verify(r)
	if err != nil {
		return Actor{}, err
	}
	switch r.Method {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		return session.Actor, nil
	}
	origins := r.Header.Values("Origin")
	tokens := r.Header.Values(CSRFHeader)
	if len(origins) != 1 || origins[0] != a.origin || len(tokens) != 1 {
		return Actor{}, errCSRF
	}
	digest, err := digestSecret(tokens[0])
	if err != nil || subtle.ConstantTimeCompare(digest[:], session.CSRF[:]) != 1 {
		return Actor{}, errCSRF
	}
	return session.Actor, nil
}

func validOrigin(origin string) bool {
	parsed, ok := httpsURL(origin)
	return ok && origin == "https://"+parsed.Host
}

func httpsURL(raw string) (*url.URL, bool) {
	parsed, err := url.Parse(raw)
	return parsed, err == nil && parsed.Scheme == "https" && parsed.Hostname() != "" &&
		parsed.User == nil && parsed.Fragment == "" && !strings.Contains(raw, "#")
}
