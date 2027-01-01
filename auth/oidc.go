package auth

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

const attemptCookie = "__Host-oidc-attempt"

// Attempt contains short-lived OIDC exchange state. Protect Verifier and Nonce
// like credentials, and delete them on consumption or expiry.
type Attempt struct {
	Verifier  string
	Nonce     string
	ExpiresAt time.Time
}

// AttemptStore persists short-lived login attempts by state digest. CreateAttempt
// inserts only if absent. ConsumeAttempt must match the browser digest and
// check expiry against now, then remove and return the record atomically.
// A missing, mismatched, expired, or consumed attempt returns ErrInvalid.
// A mismatched browser must leave the valid attempt intact.
type AttemptStore interface {
	CreateAttempt(ctx context.Context, state, browser Digest, attempt Attempt) error
	ConsumeAttempt(ctx context.Context, state, browser Digest, now time.Time) (Attempt, error)
}

// OIDCConfig configures one trusted issuer and a fixed HTTPS callback.
// The callback must accept a top-level GET. Use a distinct callback per
// issuer when supporting multiple providers. AttemptTTL defaults to five
// minutes. HTTPClient can supply a transport and timeout.
type OIDCConfig struct {
	Issuer       string
	ClientID     string
	ClientSecret string
	RedirectURL  string
	AttemptTTL   time.Duration
	HTTPClient   *http.Client
}

// OIDC implements the authorization code flow with PKCE S256.
type OIDC struct {
	config                oauth2.Config
	client                *http.Client
	verifier              *oidc.IDTokenVerifier
	store                 AttemptStore
	ttl                   time.Duration
	issuer                string
	scope                 string
	requireResponseIssuer bool
}

// Discover loads and validates OIDC provider metadata for a configured issuer.
func Discover(ctx context.Context, config OIDCConfig, store AttemptStore) (*OIDC, error) {
	issuer, issuerOK := httpsURL(config.Issuer)
	callback, callbackOK := httpsURL(config.RedirectURL)
	if store == nil || !identifier(config.ClientID) || !issuerOK || !callbackOK ||
		issuer.RawQuery != "" || issuer.ForceQuery || callback.RawQuery != "" || callback.ForceQuery {
		return nil, ErrConfiguration
	}
	if config.AttemptTTL == 0 {
		config.AttemptTTL = 5 * time.Minute
	}
	if config.AttemptTTL < time.Second {
		return nil, ErrConfiguration
	}

	client := http.Client{}
	if config.HTTPClient != nil {
		client.Transport = config.HTTPClient.Transport
		client.Timeout = config.HTTPClient.Timeout
	}
	if client.Timeout == 0 {
		client.Timeout = 10 * time.Second
	}
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	ctx = oidc.ClientContext(ctx, &client)
	provider, err := oidc.NewProvider(ctx, config.Issuer)
	if err != nil {
		return nil, ErrUnavailable
	}
	endpoint := provider.Endpoint()
	var metadata struct {
		JWKSURL        string   `json:"jwks_uri"`
		AuthMethods    []string `json:"token_endpoint_auth_methods_supported"`
		PKCE           []string `json:"code_challenge_methods_supported"`
		ResponseIssuer bool     `json:"authorization_response_iss_parameter_supported"`
	}
	if err := provider.Claims(&metadata); err != nil {
		return nil, ErrConfiguration
	}
	for _, endpointURL := range []string{endpoint.AuthURL, endpoint.TokenURL, metadata.JWKSURL} {
		if _, ok := httpsURL(endpointURL); !ok {
			return nil, ErrConfiguration
		}
	}
	if len(metadata.PKCE) != 0 && !slices.Contains(metadata.PKCE, "S256") {
		return nil, ErrConfiguration
	}
	switch {
	case config.ClientSecret == "" && (len(metadata.AuthMethods) == 0 || slices.Contains(metadata.AuthMethods, "none")):
		endpoint.AuthStyle = oauth2.AuthStyleInParams
	case config.ClientSecret != "" && (len(metadata.AuthMethods) == 0 || slices.Contains(metadata.AuthMethods, "client_secret_basic")):
		endpoint.AuthStyle = oauth2.AuthStyleInHeader
	case config.ClientSecret != "" && slices.Contains(metadata.AuthMethods, "client_secret_post"):
		endpoint.AuthStyle = oauth2.AuthStyleInParams
	default:
		return nil, ErrConfiguration
	}
	return &OIDC{
		config: oauth2.Config{
			ClientID: config.ClientID, ClientSecret: config.ClientSecret,
			RedirectURL: config.RedirectURL, Endpoint: endpoint, Scopes: []string{oidc.ScopeOpenID},
		},
		client: &client, verifier: provider.Verifier(&oidc.Config{ClientID: config.ClientID}),
		store: store, ttl: config.AttemptTTL, issuer: config.Issuer,
		scope:                 config.Issuer + "\x00" + config.ClientID + "\x00" + config.RedirectURL,
		requireResponseIssuer: metadata.ResponseIssuer,
	}, nil
}

// Begin creates one pending login for this browser cookie and returns the
// authorization URL. Starting another flow replaces the browser cookie.
func (o *OIDC) Begin(w http.ResponseWriter, r *http.Request) (string, error) {
	state, stateDigest := newSecret()
	browser, browserDigest := newSecret()
	nonce, _ := newSecret()
	attempt := Attempt{Verifier: oauth2.GenerateVerifier(), Nonce: nonce, ExpiresAt: time.Now().Add(o.ttl)}
	if err := o.store.CreateAttempt(r.Context(), o.scopedState(stateDigest), browserDigest, attempt); err != nil {
		return "", storeError(err)
	}
	setCookie(w, attemptCookie, browser, attempt.ExpiresAt, true)
	return o.config.AuthCodeURL(state, oauth2.S256ChallengeOption(attempt.Verifier), oidc.Nonce(nonce)), nil
}

// Complete consumes the matching attempt before exchanging the authorization
// code. A failed exchange requires a new attempt. It returns a verified
// identity, which the caller can use to create an application session.
func (o *OIDC) Complete(w http.ResponseWriter, r *http.Request) (Actor, error) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	if r.Method != http.MethodGet {
		return Actor{}, ErrInvalid
	}
	query, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil || len(query["state"]) != 1 {
		return Actor{}, ErrInvalid
	}
	state, err := digestSecret(query.Get("state"))
	if err != nil {
		return Actor{}, err
	}
	browser, err := cookieDigest(r, attemptCookie)
	if err != nil {
		return Actor{}, err
	}
	now := time.Now()
	attempt, err := o.store.ConsumeAttempt(r.Context(), o.scopedState(state), browser, now)
	if err != nil {
		return Actor{}, storeError(err)
	}
	setCookie(w, attemptCookie, "", time.Time{}, true)
	issuers := query["iss"]
	if (len(issuers) != 0 || o.requireResponseIssuer) && (len(issuers) != 1 || issuers[0] != o.issuer) {
		return Actor{}, ErrInvalid
	}
	if !now.Before(attempt.ExpiresAt) || attempt.Nonce == "" || attempt.Verifier == "" ||
		len(query["error"]) != 0 || len(query["code"]) != 1 || query.Get("code") == "" {
		return Actor{}, ErrInvalid
	}

	ctx := oidc.ClientContext(r.Context(), o.client)
	token, err := o.config.Exchange(ctx, query.Get("code"), oauth2.VerifierOption(attempt.Verifier))
	if err != nil {
		var rejected *oauth2.RetrieveError
		if errors.As(err, &rejected) && rejected.ErrorCode == "invalid_grant" {
			return Actor{}, ErrInvalid
		}
		return Actor{}, ErrUnavailable
	}
	raw, _ := token.Extra("id_token").(string)
	verified, err := o.verifier.Verify(ctx, raw)
	if err != nil {
		// go-oidc v3.22.0 formats key set errors with %v, discarding the cause.
		if strings.HasPrefix(err.Error(), "failed to verify signature: fetching keys oidc: get keys failed: 503 ") {
			return Actor{}, ErrUnavailable
		}
		return Actor{}, ErrInvalid
	}
	if subtle.ConstantTimeCompare([]byte(verified.Nonce), []byte(attempt.Nonce)) != 1 {
		return Actor{}, ErrInvalid
	}
	if verified.AccessTokenHash != "" && verified.VerifyAccessToken(token.AccessToken) != nil {
		return Actor{}, ErrInvalid
	}
	var claims struct {
		AuthorizedParty string `json:"azp"`
	}
	if err := verified.Claims(&claims); err != nil ||
		((len(verified.Audience) > 1 || claims.AuthorizedParty != "") && claims.AuthorizedParty != o.config.ClientID) {
		return Actor{}, ErrInvalid
	}
	actor := Actor{Issuer: verified.Issuer, Subject: verified.Subject, Type: Person, Method: OIDCMethod}
	if !actor.Valid() {
		return Actor{}, ErrInvalid
	}
	return actor, nil
}

func (o *OIDC) scopedState(state Digest) Digest {
	return sha256.Sum256([]byte(o.scope + "\x00" + string(state[:])))
}
