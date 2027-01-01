package auth_test

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ArtefactoO/platform-kit/auth"
	"golang.org/x/oauth2"
)

const clientID = "test-client"

type testFlow struct {
	challenge, nonce string
}

func TestOIDCAuthorizationCode(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	otherKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	var flows sync.Map
	var exchanges atomic.Int32
	var keyFailure atomic.Int32
	mux := http.NewServeMux()
	server := httptest.NewTLSServer(mux)
	defer server.Close()
	issuer := server.URL
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		replyJSON(w, map[string]any{
			"issuer": issuer, "authorization_endpoint": issuer + "/authorize",
			"token_endpoint": issuer + "/token", "jwks_uri": issuer + "/keys",
			"id_token_signing_alg_values_supported":          []string{"RS256"},
			"token_endpoint_auth_methods_supported":          []string{"none"},
			"code_challenge_methods_supported":               []string{"S256"},
			"authorization_response_iss_parameter_supported": true,
		})
	})
	mux.HandleFunc("/keys", func(w http.ResponseWriter, _ *http.Request) {
		if status := keyFailure.Swap(0); status != 0 {
			http.Error(w, "keys temporarily unavailable", int(status))
			return
		}
		replyJSON(w, map[string]any{"keys": []map[string]string{{
			"kty": "RSA", "alg": "RS256", "kid": "test-key", "use": "sig",
			"n": base64.RawURLEncoding.EncodeToString(key.N.Bytes()),
			"e": base64.RawURLEncoding.EncodeToString(big.NewInt(int64(key.E)).Bytes()),
		}}})
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		exchanges.Add(1)
		if r.Method != http.MethodPost || r.ParseForm() != nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		code := r.Form.Get("code")
		value, ok := flows.Load(code)
		if !ok {
			http.Error(w, "unknown code", http.StatusBadRequest)
			return
		}
		flow := value.(testFlow)
		if r.Form.Get("grant_type") != "authorization_code" || r.Form.Get("client_id") != clientID ||
			r.Form.Get("redirect_uri") != origin+"/callback" ||
			oauth2.S256ChallengeFromVerifier(r.Form.Get("code_verifier")) != flow.challenge {
			http.Error(w, "bad exchange", http.StatusBadRequest)
			return
		}
		if code == "outage" {
			http.Error(w, "provider down", http.StatusBadGateway)
			return
		}
		if code == "grant-rejected" {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			replyJSON(w, map[string]string{"error": "invalid_grant"})
			return
		}
		now := time.Now()
		claims := map[string]any{
			"iss": issuer, "sub": "principal", "aud": clientID,
			"iat": now.Unix(), "exp": now.Add(time.Hour).Unix(), "nonce": flow.nonce,
		}
		signer := key
		switch code {
		case "wrong-nonce":
			claims["nonce"] = "other"
		case "wrong-audience":
			claims["aud"] = "other-client"
		case "wrong-party":
			claims["aud"] = []string{clientID, "other-client"}
			claims["azp"] = "other-client"
		case "wrong-issuer":
			claims["iss"] = "https://other.example"
		case "expired":
			claims["iat"] = now.Add(-time.Hour).Unix()
			claims["exp"] = now.Add(-time.Minute).Unix()
		case "wrong-signature":
			signer = otherKey
		case "wrong-at-hash":
			claims["at_hash"] = "invalid"
		}
		idToken, err := signJWT(signer, claims)
		if err != nil {
			http.Error(w, "signing failed", http.StatusInternalServerError)
			return
		}
		replyJSON(w, map[string]string{"access_token": "fixture", "token_type": "Bearer", "id_token": idToken})
	})
	store := newStore()
	login, err := auth.Discover(t.Context(), auth.OIDCConfig{
		Issuer: issuer, ClientID: clientID, RedirectURL: origin + "/callback", HTTPClient: server.Client(),
	}, store)
	if err != nil {
		t.Fatal(err)
	}

	for _, test := range []struct {
		code string
		want error
	}{
		{"jwks-bad-gateway", auth.ErrUnavailable},
		{"jwks-unavailable", auth.ErrUnavailable},
		{"jwks-timeout", auth.ErrUnavailable},
		{"success", nil},
		{"wrong-nonce", auth.ErrInvalid},
		{"wrong-audience", auth.ErrInvalid},
		{"wrong-party", auth.ErrInvalid},
		{"wrong-issuer", auth.ErrInvalid},
		{"expired", auth.ErrInvalid},
		{"wrong-signature", auth.ErrInvalid},
		{"wrong-at-hash", auth.ErrInvalid},
		{"grant-rejected", auth.ErrInvalid},
		{"outage", auth.ErrUnavailable},
		{"wrong-response-issuer", auth.ErrInvalid},
	} {
		t.Run(test.code, func(t *testing.T) {
			switch test.code {
			case "jwks-bad-gateway":
				keyFailure.Store(http.StatusBadGateway)
			case "jwks-unavailable":
				keyFailure.Store(http.StatusServiceUnavailable)
			case "jwks-timeout":
				keyFailure.Store(http.StatusGatewayTimeout)
			}
			w := httptest.NewRecorder()
			location, err := login.Begin(w, httptest.NewRequest(http.MethodGet, origin+"/login", nil))
			if err != nil {
				t.Fatal(err)
			}
			target, err := url.Parse(location)
			if err != nil {
				t.Fatal(err)
			}
			query := target.Query()
			state, nonce, challenge := query.Get("state"), query.Get("nonce"), query.Get("code_challenge")
			if target.Path != "/authorize" || query.Get("code_challenge_method") != "S256" ||
				query.Get("scope") != "openid" || query.Get("response_type") != "code" ||
				state == "" || nonce == "" || challenge == "" || state == nonce {
				t.Fatal("incomplete OIDC authorization request")
			}
			flows.Store(test.code, testFlow{challenge: challenge, nonce: nonce})
			cookies := w.Result().Cookies()
			if len(cookies) != 1 || !cookies[0].Secure || !cookies[0].HttpOnly ||
				cookies[0].SameSite != http.SameSiteLaxMode || !strings.HasPrefix(cookies[0].Name, "__Host-") {
				t.Fatal("unsafe browser binding cookie")
			}

			callbackIssuer := issuer
			if test.code == "wrong-response-issuer" {
				callbackIssuer = "https://other.example"
			}
			params := url.Values{"state": {state}, "code": {test.code}, "iss": {callbackIssuer}}
			callback := origin + "/callback?" + params.Encode()
			r := httptest.NewRequest(http.MethodGet, callback, nil)
			before := exchanges.Load()
			otherBrowser := *cookies[0]
			otherBrowser.Value = strings.Repeat("A", 43)
			r.AddCookie(&otherBrowser)
			if _, err := login.Complete(httptest.NewRecorder(), r); !errors.Is(err, auth.ErrInvalid) || exchanges.Load() != before {
				t.Fatal("unbound browser reached token exchange")
			}

			r = httptest.NewRequest(http.MethodGet, callback, nil)
			r.AddCookie(cookies[0])
			w = httptest.NewRecorder()
			actor, err := login.Complete(w, r)
			if !errors.Is(err, test.want) {
				t.Fatalf("got %v, want %v", err, test.want)
			}
			if test.want == nil && (actor.Issuer != issuer || actor.Subject != "principal" || actor.Method != auth.OIDCMethod || actor.Type != auth.Person) {
				t.Fatalf("unexpected identity: %+v", actor)
			}
			if cleared := w.Result().Cookies(); len(cleared) != 1 || cleared[0].MaxAge != -1 {
				t.Fatal("completed attempt cookie was not cleared")
			}
			after := exchanges.Load()
			if test.code == "wrong-response-issuer" && after != before {
				t.Fatal("mismatched issuer reached token exchange")
			}
			if _, err := login.Complete(httptest.NewRecorder(), r); !errors.Is(err, auth.ErrInvalid) || exchanges.Load() != after {
				t.Fatal("consumed attempt reached token exchange")
			}
		})
	}
}

func signJWT(key *rsa.PrivateKey, claims map[string]any) (string, error) {
	header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RS256","kid":"test-key"}`))
	data, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	unsigned := header + "." + base64.RawURLEncoding.EncodeToString(data)
	digest := sha256.Sum256([]byte(unsigned))
	sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest[:])
	if err != nil {
		return "", err
	}
	return unsigned + "." + base64.RawURLEncoding.EncodeToString(sig), nil
}

func replyJSON(w http.ResponseWriter, value any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(value)
}
