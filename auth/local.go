package auth

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/ArtefactoO/platform-kit/problem"
	"golang.org/x/crypto/argon2"
)

const (
	localPHC       = "$argon2id$v=19$m=65536,t=3,p=1$"
	localMemory    = 64 * 1024 // KiB
	localTime      = 3
	localThreads   = 1
	localSaltBytes = 16
	localHashBytes = 32
	localNameBytes = 128
	localBodyBytes = 8 * 1024
	localInterval  = 2 * time.Second
)

var localBase64 = base64.RawStdEncoding.Strict()

// LocalLogin handles login and authorization for one configured administrator.
// A nil instance disables both. Use one instance per process for the account.
type LocalLogin struct {
	sessions *Sessions
	origin   string
	actor    Actor
	salt     []byte
	hash     []byte

	mu   sync.Mutex
	next time.Time
}

// HashLocalPassword generates a salted Argon2id PHC string for provisioning.
// Passwords must be valid UTF-8, at least 15 characters and at most 1024 bytes.
// Keep both the password and the returned verifier in secret storage.
func HashLocalPassword(password string) (string, error) {
	if !validLocalPassword(password) {
		return "", ErrConfiguration
	}
	var salt [localSaltBytes]byte
	rand.Read(salt[:])
	hash := deriveLocalPassword(password, salt[:])
	return localPHC + localBase64.EncodeToString(salt[:]) + "$" + localBase64.EncodeToString(hash), nil
}

// NewLocalLogin configures one account using a hash from HashLocalPassword.
// The username must be at most 128 bytes and origin must be an exact HTTPS
// Origin without a path. Share sessions with the application's Authenticator.
// Replace the instance in the login handler and policy when changing settings.
// Use a freshly salted hash when re-enabling an account to retire prior grants.
func NewLocalLogin(sessions *Sessions, origin, username, passwordHash string) (*LocalLogin, error) {
	if sessions == nil || sessions.store == nil || !validOrigin(origin) ||
		len(username) > localNameBytes || !identifier(username) {
		return nil, ErrConfiguration
	}
	saltLen := localBase64.EncodedLen(localSaltBytes)
	hashLen := localBase64.EncodedLen(localHashBytes)
	if len(passwordHash) != len(localPHC)+saltLen+1+hashLen ||
		!strings.HasPrefix(passwordHash, localPHC) {
		return nil, ErrConfiguration
	}
	fields := passwordHash[len(localPHC):]
	if fields[saltLen] != '$' {
		return nil, ErrConfiguration
	}
	salt, saltErr := localBase64.DecodeString(fields[:saltLen])
	hash, hashErr := localBase64.DecodeString(fields[saltLen+1:])
	if saltErr != nil || hashErr != nil || len(salt) != localSaltBytes || len(hash) != localHashBytes {
		return nil, ErrConfiguration
	}

	// A non-HTTPS issuer separates this identity from OIDC. Binding it to the
	// origin and verifier retires earlier grants without changing session storage.
	revision := sha256.Sum256([]byte(origin + "\x00" + passwordHash))
	return &LocalLogin{
		sessions: sessions, origin: origin, salt: salt, hash: hash,
		actor: Actor{
			Issuer:  "urn:platform-kit:local:" + base64.RawURLEncoding.EncodeToString(revision[:]),
			Subject: username, Type: Person, Method: SessionMethod,
		},
	}, nil
}

// IsAdmin reports whether an actor from a verified request is this account's
// session identity. Call it in a policy on the currently configured instance.
func (l *LocalLogin) IsAdmin(actor Actor) bool {
	return l != nil && l.sessions != nil && actor == l.actor
}

// ServeHTTP accepts HTTPS POST requests with an exact Origin and a JSON object
// containing username and password. Mount it outside OIDC authentication on a
// TLS listener with request timeouts. Success sets the session and CSRF cookies
// and returns 204. The instance admits one attempt every two seconds and one
// in flight at a time, across all source addresses. The limit is process-local.
func (l *LocalLogin) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	status := l.login(w, r)
	if status == http.StatusNoContent {
		w.WriteHeader(status)
		return
	}
	problem.Write(w, r, problem.New(status, "", ""))
}

func (l *LocalLogin) login(w http.ResponseWriter, r *http.Request) int {
	if l == nil || l.sessions == nil {
		return http.StatusNotFound
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		return http.StatusMethodNotAllowed
	}
	origins := r.Header.Values("Origin")
	if r.TLS == nil || len(origins) != 1 || origins[0] != l.origin {
		return http.StatusForbidden
	}
	if r.URL.RawQuery != "" || r.URL.ForceQuery {
		return http.StatusBadRequest
	}
	contentTypes := r.Header.Values("Content-Type")
	if len(contentTypes) != 1 {
		return http.StatusUnsupportedMediaType
	}
	mediaType, _, err := mime.ParseMediaType(contentTypes[0])
	if err != nil || mediaType != "application/json" {
		return http.StatusUnsupportedMediaType
	}

	var input struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if r.ContentLength > localBodyBytes {
		return http.StatusRequestEntityTooLarge
	}
	body := http.MaxBytesReader(w, r.Body, localBodyBytes)
	defer body.Close()
	decoder := json.NewDecoder(body)
	decoder.DisallowUnknownFields()
	err = decoder.Decode(&input)
	if err == nil {
		err = decoder.Decode(new(json.RawMessage))
		if err == io.EOF {
			err = nil
		} else if err == nil {
			return http.StatusBadRequest
		}
	}
	var tooLarge *http.MaxBytesError
	if errors.As(err, &tooLarge) {
		return http.StatusRequestEntityTooLarge
	}
	if err != nil {
		return http.StatusBadRequest
	}
	if len(input.Username) > localNameBytes || !identifier(input.Username) || !validLocalPassword(input.Password) {
		return http.StatusUnauthorized
	}

	if !l.mu.TryLock() {
		return localThrottled(w)
	}
	defer l.mu.Unlock()
	now := time.Now()
	if now.Before(l.next) {
		return localThrottled(w)
	}
	l.next = now.Add(localInterval)
	hash := deriveLocalPassword(input.Password, l.salt)
	if subtle.ConstantTimeCompare(hash, l.hash) != 1 || input.Username != l.actor.Subject {
		return http.StatusUnauthorized
	}
	if err := l.sessions.Issue(w, r, l.actor); err != nil {
		return http.StatusServiceUnavailable
	}
	return http.StatusNoContent
}

func localThrottled(w http.ResponseWriter) int {
	w.Header().Set("Retry-After", "2")
	return http.StatusTooManyRequests
}

func validLocalPassword(password string) bool {
	return len(password) <= 1024 && utf8.ValidString(password) && utf8.RuneCountInString(password) >= 15
}

func deriveLocalPassword(password string, salt []byte) []byte {
	return argon2.IDKey([]byte(password), salt, localTime, localMemory, localThreads, localHashBytes)
}
