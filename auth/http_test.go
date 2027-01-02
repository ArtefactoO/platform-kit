package auth_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/ArtefactoO/platform-kit/auth"
	"github.com/ArtefactoO/platform-kit/logging"
)

const origin = "https://app.example"

var person = auth.Actor{Issuer: "https://issuer.example", Subject: "person-1", Type: auth.Person}

func newSession(t *testing.T, store auth.SessionStore) (*auth.Sessions, []*http.Cookie) {
	t.Helper()
	sessions, err := auth.NewSessions(store, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	if err := sessions.Issue(w, httptest.NewRequest(http.MethodGet, origin, nil), person); err != nil {
		t.Fatal(err)
	}
	return sessions, w.Result().Cookies()
}

func cookieRequest(method string, cookies []*http.Cookie) *http.Request {
	r := httptest.NewRequest(method, origin, nil)
	for _, cookie := range cookies {
		r.AddCookie(cookie)
	}
	return r
}

func TestAuthenticatedRouteLogging(t *testing.T) {
	sessions, cookies := newSession(t, newStore())
	guard, err := auth.NewAuthenticator(sessions, nil, origin)
	if err != nil {
		t.Fatal(err)
	}
	allow := func(*http.Request, auth.Actor) (bool, error) { return true, nil }
	endpoint := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})
	const pattern = "GET /items/{id}"
	protectedRoute := http.NewServeMux()
	protectedRoute.Handle(pattern, guard.Require(allow, endpoint))
	protectedMux := http.NewServeMux()
	protectedMux.Handle(pattern, endpoint)

	for _, handler := range []http.Handler{protectedRoute, guard.Require(allow, protectedMux)} {
		var output bytes.Buffer
		logger := slog.New(slog.NewJSONHandler(&output, nil))
		r := cookieRequest(http.MethodGet, cookies)
		r.URL.Path = "/items/example"
		w := httptest.NewRecorder()
		logging.HTTP(logger, handler).ServeHTTP(w, r)
		var entry struct {
			Pattern string `json:"pattern"`
		}
		if err := json.Unmarshal(output.Bytes(), &entry); err != nil || w.Code != 204 || entry.Pattern != pattern {
			t.Fatalf("status %d, log %s", w.Code, output.String())
		}
	}
}

func TestSessionLifecycle(t *testing.T) {
	store := newStore()
	sessions, cookies := newSession(t, store)
	if len(cookies) != 2 {
		t.Fatalf("got %d cookies, want 2", len(cookies))
	}
	for _, cookie := range cookies {
		if !cookie.Secure || cookie.Domain != "" || cookie.Path != "/" ||
			cookie.SameSite != http.SameSiteLaxMode || !cookie.Expires.After(time.Now()) ||
			cookie.HttpOnly != (cookie.Name == auth.SessionCookie) {
			t.Errorf("unsafe attributes for %q", cookie.Name)
		}
	}
	r := cookieRequest(http.MethodPost, cookies)
	actor, err := sessions.Verify(r)
	if err != nil || actor.Method != auth.SessionMethod || actor.Subject != person.Subject {
		t.Fatalf("unexpected actor: %+v, %v", actor, err)
	}

	results := make(chan *httptest.ResponseRecorder, 2)
	errs := make(chan error, 2)
	for range 2 {
		go func() {
			w := httptest.NewRecorder()
			if err := sessions.Renew(w, r); err != nil {
				errs <- err
				return
			}
			results <- w
		}()
	}
	var renewed *httptest.ResponseRecorder
	var rejected int
	for range 2 {
		select {
		case w := <-results:
			renewed = w
		case err := <-errs:
			if !errors.Is(err, auth.ErrInvalid) {
				t.Fatal(err)
			}
			rejected++
		}
	}
	if renewed == nil || rejected != 1 {
		t.Fatal("renewal must have exactly one winner")
	}
	if _, err := sessions.Verify(r); !errors.Is(err, auth.ErrInvalid) {
		t.Fatalf("old session still accepted: %v", err)
	}
	renewedCookies := renewed.Result().Cookies()
	if len(renewedCookies) != 2 || cookies[0].Value == renewedCookies[0].Value ||
		cookies[1].Value == renewedCookies[1].Value {
		t.Fatal("credentials did not rotate")
	}
	next := cookieRequest(http.MethodPost, renewedCookies)
	if _, err := sessions.Verify(next); err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	if err := sessions.Logout(w, next); err != nil {
		t.Fatal(err)
	}
	for _, cookie := range w.Result().Cookies() {
		if cookie.MaxAge != -1 {
			t.Errorf("cookie %q was not removed", cookie.Name)
		}
	}
	if _, err := sessions.Verify(next); !errors.Is(err, auth.ErrInvalid) {
		t.Fatalf("revoked session still accepted: %v", err)
	}

	_, expired := newSession(t, store)
	for digest, session := range store.sessions {
		session.ExpiresAt = time.Now().Add(-time.Minute)
		store.sessions[digest] = session
	}
	if _, err := sessions.Verify(cookieRequest(http.MethodGet, expired)); !errors.Is(err, auth.ErrInvalid) {
		t.Fatalf("expired session accepted: %v", err)
	}
}

func TestAPIKeyLifecycle(t *testing.T) {
	keys, err := auth.NewAPIKeys(newStore())
	if err != nil {
		t.Fatal(err)
	}
	for _, typ := range []auth.ActorType{auth.Person, auth.Service} {
		t.Run(string(typ), func(t *testing.T) {
			actor := auth.Actor{Issuer: "local", Subject: "owner", Type: typ}
			expiry := time.Now().Add(time.Hour)
			first, err := keys.Issue(t.Context(), actor, expiry)
			if err != nil {
				t.Fatal(err)
			}
			if got, err := keys.Verify(t.Context(), first.Token); err != nil || got.Type != typ || got.Method != auth.APIKeyMethod {
				t.Fatalf("unexpected actor: %+v, %v", got, err)
			}
			if _, err := keys.Verify(t.Context(), fmt.Sprintf("%x", first.Digest)); !errors.Is(err, auth.ErrInvalid) {
				t.Fatalf("digest treated as a credential: %v", err)
			}
			next, err := keys.Rotate(t.Context(), first.Digest, expiry)
			if err != nil || next.Token == first.Token || next.Digest == first.Digest {
				t.Fatalf("invalid rotation: %v", err)
			}
			if _, err := keys.Rotate(t.Context(), first.Digest, expiry); !errors.Is(err, auth.ErrInvalid) {
				t.Fatalf("rotated key could rotate again: %v", err)
			}
			if _, err := keys.Verify(t.Context(), first.Token); !errors.Is(err, auth.ErrInvalid) {
				t.Fatalf("rotated key remained active: %v", err)
			}
			if _, err := keys.Verify(t.Context(), next.Token); err != nil {
				t.Fatal(err)
			}
			if err := keys.Revoke(t.Context(), next.Digest); err != nil {
				t.Fatal(err)
			}
			if _, err := keys.Verify(t.Context(), next.Token); !errors.Is(err, auth.ErrInvalid) {
				t.Fatalf("revoked key remained active: %v", err)
			}
			if _, err := keys.Issue(t.Context(), actor, time.Now().Add(-time.Minute)); !errors.Is(err, auth.ErrConfiguration) {
				t.Fatalf("issued a key already expired: %v", err)
			}
		})
	}
}

type failingKeys struct{ auth.KeyStore }

func (failingKeys) GetKey(context.Context, auth.Digest) (auth.KeyRecord, error) {
	return auth.KeyRecord{}, errors.New("private backend detail")
}

func TestMiddlewarePolicyAndCredentialPrecedence(t *testing.T) {
	store := newStore()
	sessions, cookies := newSession(t, store)
	keys, err := auth.NewAPIKeys(store)
	if err != nil {
		t.Fatal(err)
	}
	key, err := keys.Issue(t.Context(), person, time.Now().Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	authenticator, err := auth.NewAuthenticator(sessions, keys, origin)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := auth.NewAuthenticator(sessions, keys, origin+"/"); !errors.Is(err, auth.ErrConfiguration) {
		t.Fatalf("accepted non-origin configuration: %v", err)
	}
	csrf := cookies[1].Value
	for _, test := range []struct {
		name, method  string
		origin, csrf  []string
		authorization []string
		noCookies     bool
		want          int
		wantMethod    auth.Method
	}{
		{name: "unauthenticated", method: http.MethodGet, noCookies: true, want: 401},
		{name: "cookie GET", method: http.MethodGet, want: 204, wantMethod: auth.SessionMethod},
		{name: "cookie POST", method: http.MethodPost, origin: []string{origin}, csrf: []string{csrf}, want: 204, wantMethod: auth.SessionMethod},
		{name: "missing origin", method: http.MethodPost, csrf: []string{csrf}, want: 403},
		{name: "untrusted origin", method: http.MethodPost, origin: []string{"https://other.example"}, csrf: []string{csrf}, want: 403},
		{name: "duplicate origin", method: http.MethodPost, origin: []string{origin, origin}, csrf: []string{csrf}, want: 403},
		{name: "wrong token", method: http.MethodPost, origin: []string{origin}, csrf: []string{"wrong"}, want: 403},
		{name: "no token", method: http.MethodPost, origin: []string{origin}, want: 403},
		{name: "valid bearer", method: http.MethodPost, authorization: []string{"bEaReR " + key.Token}, want: 204, wantMethod: auth.APIKeyMethod},
		{name: "invalid bearer", method: http.MethodGet, authorization: []string{"Bearer invalid"}, want: 401},
		{name: "empty authorization", method: http.MethodGet, authorization: []string{""}, want: 401},
		{name: "other scheme", method: http.MethodGet, authorization: []string{"Basic dGVzdA=="}, want: 401},
		{name: "multiple authorization", method: http.MethodGet, authorization: []string{"Bearer " + key.Token, "Bearer " + key.Token}, want: 401},
	} {
		t.Run(test.name, func(t *testing.T) {
			r := cookieRequest(test.method, cookies)
			if test.noCookies {
				r.Header.Del("Cookie")
			}
			r.Header[http.CanonicalHeaderKey("Authorization")] = test.authorization
			r.Header[http.CanonicalHeaderKey("Origin")] = test.origin
			r.Header[http.CanonicalHeaderKey(auth.CSRFHeader)] = test.csrf
			w := httptest.NewRecorder()
			handler := authenticator.Require(func(r *http.Request, actor auth.Actor) (bool, error) {
				if current, ok := auth.FromContext(r.Context()); !ok || current != actor || actor.Method != test.wantMethod {
					t.Fatalf("unexpected authenticated actor: %+v", actor)
				}
				return true, nil
			}, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusNoContent)
			}))
			handler.ServeHTTP(w, r)
			if w.Code != test.want || (w.Code == 401 && w.Header().Get("WWW-Authenticate") != "Bearer") {
				t.Fatalf("got %d, want %d: %s", w.Code, test.want, w.Body)
			}
		})
	}
	for _, test := range []struct {
		policy auth.Policy
		want   int
	}{
		{nil, 403},
		{func(*http.Request, auth.Actor) (bool, error) { return false, nil }, 403},
		{func(*http.Request, auth.Actor) (bool, error) { return false, errors.New("private policy detail") }, 503},
	} {
		w := httptest.NewRecorder()
		authenticator.Require(test.policy, nil).ServeHTTP(w, cookieRequest(http.MethodGet, cookies))
		if w.Code != test.want || strings.Contains(w.Body.String(), "private") {
			t.Fatalf("unexpected policy response: %d %s", w.Code, w.Body)
		}
	}
	broken, err := auth.NewAPIKeys(failingKeys{store})
	if err != nil {
		t.Fatal(err)
	}
	a, err := auth.NewAuthenticator(sessions, broken, origin)
	if err != nil {
		t.Fatal(err)
	}
	r := cookieRequest(http.MethodGet, cookies)
	r.Header.Set("Authorization", "Bearer "+key.Token)
	w := httptest.NewRecorder()
	a.Require(nil, nil).ServeHTTP(w, r)
	if w.Code != 503 || strings.Contains(w.Body.String(), "private") {
		t.Fatalf("unexpected store failure response: %d %s", w.Code, w.Body)
	}
}
