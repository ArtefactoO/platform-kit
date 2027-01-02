package auth

import (
	"context"
	"strings"
	"time"
)

const keyPrefix = "pk_"

// KeyRecord is the server-side state for a key, indexed by its digest.
type KeyRecord struct {
	Actor     Actor
	ExpiresAt time.Time
}

// KeyStore persists API key digests and their records. CreateKey inserts only
// if absent. RotateKey atomically checks old is active at now, inserts next
// with the same actor and new expiry, then removes old. GetKey and RotateKey
// return ErrInvalid for a missing or inactive digest. A failed rotation
// leaves both digests unchanged. RevokeKey may be idempotent.
type KeyStore interface {
	CreateKey(ctx context.Context, digest Digest, key KeyRecord) error
	GetKey(ctx context.Context, digest Digest) (KeyRecord, error)
	RotateKey(ctx context.Context, old, next Digest, now, expiresAt time.Time) error
	RevokeKey(ctx context.Context, digest Digest) error
}

// IssuedKey holds a one-time disclosure token and its management reference.
// Keep Token out of logs and persistent storage.
type IssuedKey struct {
	Token  string
	Digest Digest
}

// APIKeys manages opaque personal and service API keys.
type APIKeys struct{ store KeyStore }

// NewAPIKeys creates a key manager using store.
func NewAPIKeys(store KeyStore) (*APIKeys, error) {
	if store == nil {
		return nil, ErrConfiguration
	}
	return &APIKeys{store: store}, nil
}

// Issue creates a key for the supplied person or service. The application
// authorizes issuance and delivers the returned token to its intended owner.
func (k *APIKeys) Issue(ctx context.Context, actor Actor, expiresAt time.Time) (IssuedKey, error) {
	actor.Method = APIKeyMethod
	if !actor.Valid() || !time.Now().Before(expiresAt) {
		return IssuedKey{}, ErrConfiguration
	}
	secret, digest := newSecret()
	record := KeyRecord{Actor: actor, ExpiresAt: expiresAt}
	if err := k.store.CreateKey(ctx, digest, record); err != nil {
		return IssuedKey{}, storeError(err)
	}
	return IssuedKey{Token: keyPrefix + secret, Digest: digest}, nil
}

// Verify returns the actor for an active key.
func (k *APIKeys) Verify(ctx context.Context, token string) (Actor, error) {
	raw, ok := strings.CutPrefix(token, keyPrefix)
	if !ok {
		return Actor{}, ErrInvalid
	}
	digest, err := digestSecret(raw)
	if err != nil {
		return Actor{}, err
	}
	record, err := k.store.GetKey(ctx, digest)
	if err != nil {
		return Actor{}, storeError(err)
	}
	if !time.Now().Before(record.ExpiresAt) {
		return Actor{}, ErrInvalid
	}
	if record.Actor.Method != APIKeyMethod || !record.Actor.Valid() {
		return Actor{}, ErrUnavailable
	}
	return record.Actor, nil
}

// Rotate issues a replacement and invalidates the old digest atomically.
// The application authorizes management actions before calling this method.
func (k *APIKeys) Rotate(ctx context.Context, old Digest, expiresAt time.Time) (IssuedKey, error) {
	now := time.Now()
	if !now.Before(expiresAt) {
		return IssuedKey{}, ErrConfiguration
	}
	secret, digest := newSecret()
	if err := k.store.RotateKey(ctx, old, digest, now, expiresAt); err != nil {
		return IssuedKey{}, storeError(err)
	}
	return IssuedKey{Token: keyPrefix + secret, Digest: digest}, nil
}

// Revoke invalidates the key identified by digest.
func (k *APIKeys) Revoke(ctx context.Context, digest Digest) error {
	return storeError(k.store.RevokeKey(ctx, digest))
}
