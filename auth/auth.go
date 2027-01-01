// Package auth provides OIDC and local login, browser sessions, API keys, and
// HTTP authorization. The application supplies storage and domain policy.
package auth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"strings"
	"unicode"
	"unicode/utf8"
)

var (
	// ErrInvalid identifies invalid, expired, missing, or revoked credentials.
	// Stores use it for missing or stale records, including failed comparisons.
	ErrInvalid = errors.New("auth: invalid credential")
	// ErrUnavailable identifies an authentication dependency failure.
	ErrUnavailable = errors.New("auth: dependency unavailable")
	// ErrConfiguration identifies invalid setup or issuance parameters.
	ErrConfiguration = errors.New("auth: invalid configuration")
)

// ActorType identifies the kind of principal.
type ActorType string

const (
	// Person represents a human principal.
	Person ActorType = "person"
	// Service represents a non-human principal.
	Service ActorType = "service"
)

// Method identifies how the principal authenticated.
type Method string

const (
	// OIDCMethod represents identity verified by an OIDC provider.
	OIDCMethod Method = "oidc"
	// SessionMethod represents a browser session.
	SessionMethod Method = "session"
	// APIKeyMethod represents an opaque API key.
	APIKeyMethod Method = "api_key"
)

// Actor identifies a principal by the issuer and subject pair, with its current
// authentication method. It carries no domain permissions.
type Actor struct {
	Issuer  string    `json:"issuer"`
	Subject string    `json:"subject"`
	Type    ActorType `json:"type"`
	Method  Method    `json:"method"`
}

// Valid reports whether the principal and authentication method are supported.
func (a Actor) Valid() bool {
	if !identifier(a.Issuer) || !identifier(a.Subject) {
		return false
	}
	switch a.Method {
	case OIDCMethod, SessionMethod:
		return a.Type == Person
	case APIKeyMethod:
		return a.Type == Person || a.Type == Service
	default:
		return false
	}
}

func identifier(value string) bool {
	return value != "" && len(value) <= 512 && utf8.ValidString(value) &&
		strings.TrimSpace(value) == value && strings.IndexFunc(value, unicode.IsControl) == -1
}

// Digest is the SHA-256 digest of a high-entropy credential. Store digests as
// lookup keys and keep the original credentials out of databases and logs.
type Digest [sha256.Size]byte

func newSecret() (string, Digest) {
	var secret [32]byte
	rand.Read(secret[:])
	return base64.RawURLEncoding.EncodeToString(secret[:]), sha256.Sum256(secret[:])
}

func digestSecret(secret string) (Digest, error) {
	var zero Digest
	if len(secret) != base64.RawURLEncoding.EncodedLen(32) {
		return zero, ErrInvalid
	}
	bytes, err := base64.RawURLEncoding.Strict().DecodeString(secret)
	if err != nil || len(bytes) != 32 {
		return zero, ErrInvalid
	}
	return sha256.Sum256(bytes), nil
}

func storeError(err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, ErrInvalid):
		return ErrInvalid
	default:
		return ErrUnavailable
	}
}

type actorKey struct{}

// FromContext returns the actor authenticated by Authenticator.Require.
func FromContext(ctx context.Context) (Actor, bool) {
	actor, ok := ctx.Value(actorKey{}).(Actor)
	return actor, ok
}
