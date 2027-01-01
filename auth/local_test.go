package auth_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/ArtefactoO/platform-kit/auth"
	"github.com/ArtefactoO/platform-kit/logging"
)

func localHash(t *testing.T, password string) string {
	t.Helper()
	hash, err := auth.HashLocalPassword(password)
	if err != nil {
		t.Fatal(err)
	}
	return hash
}

func localLogin(t *testing.T, sessions *auth.Sessions, name, hash string) *auth.LocalLogin {
	t.Helper()
	login, err := auth.NewLocalLogin(sessions, origin, name, hash)
	if err != nil {
		t.Fatal(err)
	}
	return login
}

func localRequest(name, password string) *http.Request {
	body, err := json.Marshal(map[string]string{"username": name, "password": password})
	if err != nil {
		panic(err)
	}
	r := httptest.NewRequest(http.MethodPost, origin+"/local-login", bytes.NewReader(body))
	r.Header.Set("Origin", origin)
	r.Header.Set("Content-Type", "application/json")
	return r
}

func serveLocal(h http.Handler, r *http.Request) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func TestLocalPasswordHash(t *testing.T) {
	password := rand.Text()
	first, second := localHash(t, password), localHash(t, password)
	const profile = "$argon2id$v=19$m=65536,t=3,p=1$"
	firstFields, firstOK := strings.CutPrefix(first, profile)
	secondFields, secondOK := strings.CutPrefix(second, profile)
	firstSalt, firstTag, firstSplit := strings.Cut(firstFields, "$")
	secondSalt, secondTag, secondSplit := strings.Cut(secondFields, "$")
	if !firstOK || !secondOK || !firstSplit || !secondSplit ||
		len(firstSalt) != 22 || len(firstTag) != 43 || firstSalt == secondSalt || firstTag == secondTag {
		t.Fatal("expected independent salts and tags with the fixed PHC profile")
	}

	store := newStore()
	sessions, _ := newSession(t, store)
	localLogin(t, sessions, person.Subject, first)
	for _, invalid := range []string{
		"", first + "=", first + "$", strings.Replace(first, "v=19", "v=16", 1),
		strings.Replace(first, "m=65536", "m=655360", 1),
		strings.Replace(first, "t=3", "t=9", 1), strings.Replace(first, "p=1", "p=2", 1),
		strings.Replace(first, "argon2id", "argon2i", 1),
		profile + firstSalt[:21] + "\n$" + firstTag,
		profile + firstSalt + "$" + firstTag[:42] + "B",
		strings.Repeat("x", 8192),
	} {
		if _, err := auth.NewLocalLogin(sessions, origin, person.Subject, invalid); !errors.Is(err, auth.ErrConfiguration) {
			t.Fatal("accepted a noncanonical or unsupported verifier")
		}
	}
	for _, invalid := range []string{"", strings.Repeat("a", 14), strings.Repeat("a", 1025), strings.Repeat("\xff", 15)} {
		if _, err := auth.HashLocalPassword(invalid); !errors.Is(err, auth.ErrConfiguration) {
			t.Fatal("accepted an invalid password at provisioning")
		}
	}
	for _, name := range []string{"", " trailing ", "first\nsecond", strings.Repeat("x", 129)} {
		if _, err := auth.NewLocalLogin(sessions, origin, name, first); !errors.Is(err, auth.ErrConfiguration) {
			t.Fatal("accepted an invalid username")
		}
	}
	if _, err := auth.NewLocalLogin(sessions, origin+"/", person.Subject, first); !errors.Is(err, auth.ErrConfiguration) {
		t.Fatal("accepted a non-Origin URL")
	}
	if _, err := auth.NewLocalLogin(nil, origin, person.Subject, first); !errors.Is(err, auth.ErrConfiguration) {
		t.Fatal("accepted missing session configuration")
	}
}

func TestLocalLoginLifecycle(t *testing.T) {
	store := newStore()
	sessions, oidcCookies := newSession(t, store)
	password := rand.Text()
	hash := localHash(t, password)
	login := localLogin(t, sessions, person.Subject, hash)

	var logs bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logs, nil))
	mux := http.NewServeMux()
	mux.Handle("POST /local-login", login)
	w := serveLocal(logging.HTTP(logger, mux), localRequest(person.Subject, password))
	cookies := w.Result().Cookies()
	if w.Code != http.StatusNoContent || w.Body.Len() != 0 || len(cookies) != 2 ||
		w.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("local login status %d, cookies %d", w.Code, len(cookies))
	}
	if strings.Contains(logs.String(), password) || strings.Contains(logs.String(), hash) ||
		strings.Contains(logs.String(), person.Subject) {
		t.Fatal("credentials in login logs")
	}
	for _, cookie := range cookies {
		if !cookie.Secure || cookie.Domain != "" || cookie.Path != "/" ||
			cookie.SameSite != http.SameSiteLaxMode || !cookie.Expires.After(time.Now()) ||
			cookie.HttpOnly != (cookie.Name == auth.SessionCookie) {
			t.Errorf("unsafe attributes for %q", cookie.Name)
		}
	}
	actor, err := sessions.Verify(cookieRequest(http.MethodGet, cookies))
	if err != nil || actor.Type != auth.Person || actor.Method != auth.SessionMethod ||
		actor.Issuer == person.Issuer || actor.Subject != person.Subject || !login.IsAdmin(actor) {
		t.Fatalf("unexpected local actor: %+v, %v", actor, err)
	}
	sessionToken, err := base64.RawURLEncoding.DecodeString(cookies[0].Value)
	if err != nil {
		t.Fatal("invalid session token encoding")
	}
	csrfToken, err := base64.RawURLEncoding.DecodeString(cookies[1].Value)
	if err != nil {
		t.Fatal("invalid CSRF token encoding")
	}
	record, err := store.GetSession(t.Context(), sha256.Sum256(sessionToken))
	if err != nil || record.Actor != actor || record.CSRF != sha256.Sum256(csrfToken) {
		t.Fatal("local session was not persisted with the existing digest format")
	}

	keys, err := auth.NewAPIKeys(store)
	if err != nil {
		t.Fatal(err)
	}
	// Even a key issued for the exact local principal has no local admin grant.
	key, err := keys.Issue(t.Context(), actor, time.Now().Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	guard, err := auth.NewAuthenticator(sessions, keys, origin)
	if err != nil {
		t.Fatal(err)
	}
	ok := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})
	policy := func(current *auth.LocalLogin) auth.Policy {
		return func(_ *http.Request, actor auth.Actor) (bool, error) {
			return current.IsAdmin(actor), nil
		}
	}

	var disabled *auth.LocalLogin
	rotated := localLogin(t, sessions, person.Subject, localHash(t, password))
	renamed := localLogin(t, sessions, "other-account", hash)
	sameConfig := localLogin(t, sessions, person.Subject, hash)
	if w := serveLocal(disabled, localRequest(person.Subject, password)); w.Code != http.StatusNotFound ||
		len(w.Result().Cookies()) != 0 {
		t.Fatal("disabled login still issues a session")
	}
	bearer := httptest.NewRequest(http.MethodGet, origin, nil)
	bearer.Header.Set("Authorization", "Bearer "+key.Token)
	for _, test := range []struct {
		name    string
		current *auth.LocalLogin
		request *http.Request
		want    int
	}{
		{"local", login, cookieRequest(http.MethodGet, cookies), 204},
		{"same configuration", sameConfig, cookieRequest(http.MethodGet, cookies), 204},
		{"disabled", disabled, cookieRequest(http.MethodGet, cookies), 403},
		{"rotated", rotated, cookieRequest(http.MethodGet, cookies), 403},
		{"renamed", renamed, cookieRequest(http.MethodGet, cookies), 403},
		{"OIDC session with matching subject", login, cookieRequest(http.MethodGet, oidcCookies), 403},
		{"API key", login, bearer, 403},
		{"missing CSRF", login, cookieRequest(http.MethodPost, cookies), 403},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := serveLocal(guard.Require(policy(test.current), ok), test.request).Code; got != test.want {
				t.Fatalf("status %d, want %d", got, test.want)
			}
		})
	}

	logout := guard.Require(policy(login), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := sessions.Logout(w, r); err != nil {
			t.Error(err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	r := cookieRequest(http.MethodPost, cookies)
	r.Header.Set("Origin", origin)
	r.Header.Set(auth.CSRFHeader, cookies[1].Value)
	w = serveLocal(logout, r)
	if w.Code != http.StatusNoContent || len(w.Result().Cookies()) != 2 {
		t.Fatalf("local logout status %d", w.Code)
	}
	for _, cookie := range w.Result().Cookies() {
		if cookie.MaxAge != -1 {
			t.Errorf("cookie %q was not removed", cookie.Name)
		}
	}
	if _, err := sessions.Verify(cookieRequest(http.MethodGet, cookies)); !errors.Is(err, auth.ErrInvalid) {
		t.Fatal("revoked local session still verifies")
	}
	got, err := sessions.Verify(cookieRequest(http.MethodGet, oidcCookies))
	if err != nil || got.Issuer != person.Issuer || got.Subject != person.Subject {
		t.Fatal("ordinary session did not survive local login and logout")
	}
}

func TestLocalLoginRejectsRequest(t *testing.T) {
	password := rand.Text()
	store := newStore()
	sessions, _ := newSession(t, store)
	hash := localHash(t, password)
	login := localLogin(t, sessions, person.Subject, hash)
	for _, test := range []struct {
		name   string
		change func(*http.Request)
		want   int
	}{
		{"method", func(r *http.Request) { r.Method = http.MethodGet }, 405},
		{"plaintext", func(r *http.Request) { r.TLS = nil }, 403},
		{"missing Origin", func(r *http.Request) { r.Header.Del("Origin") }, 403},
		{"different Origin", func(r *http.Request) { r.Header.Set("Origin", "https://other.example") }, 403},
		{"multiple Origins", func(r *http.Request) { r.Header.Add("Origin", origin) }, 403},
		{"query", func(r *http.Request) { r.URL.RawQuery = "password=" + password }, 400},
		{"form", func(r *http.Request) { r.Header.Set("Content-Type", "application/x-www-form-urlencoded") }, 415},
		{"known oversized body", func(r *http.Request) { r.ContentLength = 8193 }, 413},
		{"streamed oversized body", func(r *http.Request) { appendLocalBody(r, strings.Repeat(" ", 8192)) }, 413},
		{"trailing JSON", func(r *http.Request) { appendLocalBody(r, "{}") }, 400},
	} {
		t.Run(test.name, func(t *testing.T) {
			r := localRequest(person.Subject, password)
			test.change(r)
			w := serveLocal(login, r)
			if w.Code != test.want || len(w.Result().Cookies()) != 0 ||
				strings.Contains(w.Body.String(), password) || w.Header().Get("Cache-Control") != "no-store" {
				t.Fatalf("status %d, want %d", w.Code, test.want)
			}
		})
	}

	wrongName := serveLocal(login, localRequest("unknown-account", password))
	wrongPassword := serveLocal(localLogin(t, sessions, person.Subject, hash), localRequest(person.Subject, rand.Text()))
	if wrongName.Code != 401 || wrongPassword.Code != 401 || wrongName.Body.String() != wrongPassword.Body.String() ||
		len(wrongName.Result().Cookies()) != 0 || len(wrongPassword.Result().Cookies()) != 0 || len(store.sessions) != 1 {
		t.Fatal("credential failures were distinguishable or changed session storage")
	}
}

func appendLocalBody(r *http.Request, suffix string) {
	r.Body = io.NopCloser(io.MultiReader(r.Body, strings.NewReader(suffix)))
	r.ContentLength = -1
}

func TestLocalLoginStoreFailure(t *testing.T) {
	password := rand.Text()
	store := &blockedSessionStore{SessionStore: newStore()}
	sessions, err := auth.NewSessions(store, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	login := localLogin(t, sessions, person.Subject, localHash(t, password))
	w := serveLocal(login, localRequest(person.Subject, password))
	if w.Code != http.StatusServiceUnavailable || len(w.Result().Cookies()) != 0 ||
		strings.Contains(w.Body.String(), "private") || strings.Contains(w.Body.String(), password) {
		t.Fatalf("unexpected store failure response: %d", w.Code)
	}
}

type blockedSessionStore struct {
	auth.SessionStore
	entered chan struct{}
	release chan struct{}
}

func (s *blockedSessionStore) CreateSession(ctx context.Context, digest auth.Digest, record auth.SessionRecord) error {
	if s.entered == nil {
		return errors.New("private backend detail")
	}
	s.entered <- struct{}{}
	<-s.release
	return s.SessionStore.CreateSession(ctx, digest, record)
}

func TestLocalLoginThrottlesConcurrentAndFrequentAttempts(t *testing.T) {
	password := rand.Text()
	hash := localHash(t, password)
	synctest.Test(t, func(t *testing.T) {
		store := &blockedSessionStore{
			SessionStore: newStore(),
			entered:      make(chan struct{}),
			release:      make(chan struct{}),
		}
		sessions, err := auth.NewSessions(store, time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		login := localLogin(t, sessions, person.Subject, hash)
		first := make(chan *httptest.ResponseRecorder, 1)
		go func() { first <- serveLocal(login, localRequest(person.Subject, password)) }()
		select {
		case <-store.entered:
		case <-time.After(time.Second):
			t.Fatal("first attempt did not reach session storage")
		}
		checkThrottled := func() {
			r := localRequest(person.Subject, password)
			r.RemoteAddr = "192.0.2.1:1234"
			w := serveLocal(login, r)
			if w.Code != http.StatusTooManyRequests || w.Header().Get("Retry-After") != "2" ||
				len(w.Result().Cookies()) != 0 {
				t.Errorf("expected a throttled attempt, got %d", w.Code)
			}
		}
		checkThrottled()
		close(store.release)
		if w := <-first; w.Code != http.StatusNoContent {
			t.Fatalf("first attempt status %d", w.Code)
		}
		checkThrottled()
		<-time.After(2 * time.Second)
		w := serveLocal(login, localRequest(person.Subject, rand.Text()))
		if w.Code != http.StatusUnauthorized {
			t.Fatalf("attempt after cooldown status %d", w.Code)
		}
		checkThrottled()
	})
}
