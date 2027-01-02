package auth_test

import (
	"context"
	"sync"
	"time"

	"github.com/ArtefactoO/platform-kit/auth"
)

type savedAttempt struct {
	browser auth.Digest
	attempt auth.Attempt
}

type testStore struct {
	mu       sync.Mutex
	attempts map[auth.Digest]savedAttempt
	sessions map[auth.Digest]auth.SessionRecord
	keys     map[auth.Digest]auth.KeyRecord
}

func newStore() *testStore {
	return &testStore{
		attempts: make(map[auth.Digest]savedAttempt),
		sessions: make(map[auth.Digest]auth.SessionRecord),
		keys:     make(map[auth.Digest]auth.KeyRecord),
	}
}

func (s *testStore) CreateAttempt(_ context.Context, state, browser auth.Digest, attempt auth.Attempt) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.attempts[state]; ok {
		return auth.ErrInvalid
	}
	s.attempts[state] = savedAttempt{browser, attempt}
	return nil
}

func (s *testStore) ConsumeAttempt(_ context.Context, state, browser auth.Digest, now time.Time) (auth.Attempt, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	item, ok := s.attempts[state]
	if !ok || item.browser != browser || !now.Before(item.attempt.ExpiresAt) {
		return auth.Attempt{}, auth.ErrInvalid
	}
	delete(s.attempts, state)
	return item.attempt, nil
}

func (s *testStore) CreateSession(_ context.Context, digest auth.Digest, session auth.SessionRecord) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.sessions[digest]; ok {
		return auth.ErrInvalid
	}
	s.sessions[digest] = session
	return nil
}

func (s *testStore) GetSession(_ context.Context, digest auth.Digest) (auth.SessionRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	record, ok := s.sessions[digest]
	if !ok {
		return auth.SessionRecord{}, auth.ErrInvalid
	}
	return record, nil
}

func (s *testStore) RotateSession(_ context.Context, old, next, csrf auth.Digest, now, expiresAt time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	record, ok := s.sessions[old]
	if _, exists := s.sessions[next]; exists || !ok || !now.Before(record.ExpiresAt) {
		return auth.ErrInvalid
	}
	record.CSRF = csrf
	record.ExpiresAt = expiresAt
	s.sessions[next] = record
	delete(s.sessions, old)
	return nil
}

func (s *testStore) RevokeSession(_ context.Context, digest auth.Digest) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.sessions, digest)
	return nil
}

func (s *testStore) CreateKey(_ context.Context, digest auth.Digest, key auth.KeyRecord) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.keys[digest]; ok {
		return auth.ErrInvalid
	}
	s.keys[digest] = key
	return nil
}

func (s *testStore) GetKey(_ context.Context, digest auth.Digest) (auth.KeyRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	record, ok := s.keys[digest]
	if !ok {
		return auth.KeyRecord{}, auth.ErrInvalid
	}
	return record, nil
}

func (s *testStore) RotateKey(_ context.Context, old, next auth.Digest, now, expiresAt time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	record, ok := s.keys[old]
	if _, exists := s.keys[next]; exists || !ok || !now.Before(record.ExpiresAt) {
		return auth.ErrInvalid
	}
	record.ExpiresAt = expiresAt
	s.keys[next] = record
	delete(s.keys, old)
	return nil
}

func (s *testStore) RevokeKey(_ context.Context, digest auth.Digest) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.keys, digest)
	return nil
}
