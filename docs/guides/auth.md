# Sign in and protect HTTP routes

A user signs in through an OpenID Connect provider or a local administrator account. Both paths can issue a browser session. A client with an API key sends it as a bearer token. The service decides what each authenticated actor can do.

## Storage contracts

Use shared storage when requests can reach different replicas. Implement the interfaces for the methods you enable. The [in-memory test store](../../auth/store_test.go) illustrates the required operations.

| Interface | What the application must guarantee |
| --- | --- |
| [AttemptStore](../../auth/oidc.go) | Insert a new attempt once. On consumption, match the browser digest, check expiry and remove the record atomically. A browser mismatch must leave the valid attempt intact. Protect the verifier and nonce until consumption or expiry. |
| [SessionStore](../../auth/session.go) | Store the session digest, actor, CSRF digest and expiry. On renewal, verify the old session is active and replace both digests atomically, retaining the actor. Revoke the presented digest on logout. |
| [KeyStore](../../auth/apikey.go) | Index keys by digest. Rotate only an active key and keep its owner. A failed rotation must leave the original key usable. |

Return `auth.ErrInvalid` for unknown, expired or revoked credentials. Return a separate error for storage outages. This distinction lets a client preserve its session when verification fails temporarily.

## OIDC login and callback

Register a fixed HTTPS callback with the provider. The example uses `https://app.example/auth/callback`, a top-level GET, and requests the `openid` scope. Load the issuer, client ID and any client secret from trusted configuration. Use a distinct callback per issuer.

The following functions belong in your application. They use the stores above. Create sessions once with `auth.NewSessions(sessionStore, time.Hour)` and check the returned error.

```go
package accounts

import (
	"context"
	"errors"
	"net/http"

	"github.com/ArtefactoO/platform-kit/auth"
	"github.com/ArtefactoO/platform-kit/problem"
)

func RegisterOIDC(ctx context.Context, mux *http.ServeMux, sessions *auth.Sessions,
	attempts auth.AttemptStore, issuer, clientID, clientSecret string) error {
	login, err := auth.Discover(ctx, auth.OIDCConfig{
		Issuer: issuer, ClientID: clientID, ClientSecret: clientSecret,
		RedirectURL: "https://app.example/auth/callback",
	}, attempts)
	if err != nil {
		return err
	}

	mux.HandleFunc("GET /auth/login", func(w http.ResponseWriter, r *http.Request) {
		location, err := login.Begin(w, r)
		if err != nil {
			problem.Write(w, r, problem.New(503, "login_unavailable", ""))
			return
		}
		http.Redirect(w, r, location, http.StatusFound)
	})
	mux.HandleFunc("GET /auth/callback", func(w http.ResponseWriter, r *http.Request) {
		actor, err := login.Complete(w, r)
		if errors.Is(err, auth.ErrInvalid) {
			problem.Write(w, r, problem.New(401, "login_rejected", ""))
			return
		}
		if err != nil {
			problem.Write(w, r, problem.New(503, "login_unavailable", ""))
			return
		}
		if err := sessions.Issue(w, r, actor); err != nil {
			problem.Write(w, r, problem.New(503, "session_unavailable", ""))
			return
		}
		http.Redirect(w, r, "/", http.StatusSeeOther)
	})
	return nil
}
```

`Begin` creates a browser-bound attempt with a five-minute default lifetime. Starting another flow replaces the attempt cookie. `Complete` consumes the matching attempt before exchanging the code with PKCE S256. Start a fresh login after a failed exchange.

The returned actor identifies a person by issuer and subject. `Issue` sets the session and CSRF cookies before the redirect. Enforce application permissions on each protected route. The [OIDC test](../../auth/oidc_test.go) exercises a TLS provider, including a key server outage, a rejected signature and a repeated callback.

## Route policy and logout

Set `origin` to the exact browser origin, such as `https://app.example` without a trailing slash. Supply `nil` for `keys` if you accept only sessions. For API-key-only handlers, use `auth.NewAuthenticator(nil, keys, "")`.

```go
package accounts

import (
	"net/http"

	"github.com/ArtefactoO/platform-kit/auth"
	"github.com/ArtefactoO/platform-kit/problem"
)

func RegisterRoutes(mux *http.ServeMux, sessions *auth.Sessions, keys *auth.APIKeys,
	origin string, canEdit auth.Policy, update http.Handler) error {
	guard, err := auth.NewAuthenticator(sessions, keys, origin)
	if err != nil {
		return err
	}
	mux.Handle("PUT /items/{id}", guard.Require(canEdit, update))

	sessionOnly := func(_ *http.Request, actor auth.Actor) (bool, error) {
		return actor.Method == auth.SessionMethod, nil
	}
	mux.Handle("POST /auth/logout", guard.Require(sessionOnly, http.HandlerFunc(
		func(w http.ResponseWriter, r *http.Request) {
			if err := sessions.Logout(w, r); err != nil {
				problem.Write(w, r, problem.New(503, "logout_unavailable", ""))
				return
			}
			w.WriteHeader(http.StatusNoContent)
		},
	)))
	return nil
}
```

Register `Require` inside the mux so the [access log](logging.md) can include the route pattern even for a denied request. Have `canEdit` check the specific `r.PathValue("id")` and the actor's issuer, subject, type and method. A nil policy denies access. A handler can retrieve the verified actor with `auth.FromContext(r.Context())`.

For cookie requests other than GET, HEAD and OPTIONS, send the exact Origin and copy the value of `__Host-csrf` into the `X-CSRF-Token` header. The session cookie is HttpOnly. Protect `sessions.Renew` with the same session-only policy as logout. Renewal rotates both cookies, so read the current CSRF value for each write.

| Response from Require | Client action |
| --- | --- |
| 401 | Obtain valid credentials. An Authorization header selects bearer authentication even if a session cookie is present. |
| 403 | Check the actor's permissions or the Origin and CSRF header. |
| 503 | Retry when the store or policy dependency recovers. Keep the existing session. |

## Local administrator

Register the local handler independently of OIDC discovery. If discovery fails, the application must still start its HTTPS listener and reach the session store for this login to work.

1. Provision one account with `auth.HashLocalPassword`. Use a UTF-8 password of at least 15 characters and at most 1024 bytes. Keep the returned Argon2id string in secret storage. All replicas need the same origin, username and hash.
2. Construct `local, err := auth.NewLocalLogin(sessions, origin, username, passwordHash)` once per process. Check the error before registering `mux.Handle("POST /local-login", local)`.
3. Send `application/json` with `username` and `password` in the body, an exact Origin and no query string. The handler requires TLS on the request received by Go. If a proxy terminates browser TLS, use HTTPS on the upstream connection too.
4. Gate administrative actions with `local.IsAdmin(actor)` inside a policy. The check binds access to the configured session identity. An OIDC user with the same name and an API key issued to the local actor both fail this check.

Success returns 204 and sets both cookies. A single instance admits one password check every two seconds and one in flight at a time. A throttled attempt returns 429 with `Retry-After: 2`. The limit applies per process across all source addresses.

When rotating the hash, replace the login handler and the policy together on every replica. When disabling the account, remove its route and its grant. Use a newly salted hash when re-enabling it to prevent old sessions from regaining admin access.

Run the [local login example](../../auth/local_example_test.go) from the repository root.

```sh
go test ./auth -run '^ExampleLocalLogin$' -v
```

## Personal and service keys

Construct `keys` with `auth.NewAPIKeys(keyStore)`. Authorize the management action before calling `keys.Issue(ctx, actor, expiresAt)`. Use `auth.Person` or `auth.Service` and a future expiry. Deliver `IssuedKey.Token` once to the owner. Use `IssuedKey.Digest` for management operations.

A client sends the token in `Authorization: Bearer …`. Use `keys.Rotate(ctx, oldDigest, newExpiry)` to replace it, or `keys.Revoke(ctx, digest)` to revoke it. The [key lifecycle tests](../../auth/http_test.go) cover both actor types and credential precedence.

[Package index](../../README.md#package-guides)
