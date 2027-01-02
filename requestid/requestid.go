// Package requestid attaches a server-generated ID to each HTTP request.
package requestid

import (
	"context"
	"crypto/rand"
	"net/http"
)

// Header is the response header carrying the server-generated request ID.
const Header = "X-Request-ID"

type contextKey struct{}

// FromContext returns the request ID, or an empty string outside Middleware.
func FromContext(ctx context.Context) string {
	id, _ := ctx.Value(contextKey{}).(string)
	return id
}

// Middleware generates a fresh ID for every request, ignoring inbound IDs.
func Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := rand.Text()
		w.Header().Set(Header, id)
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), contextKey{}, id)))
	})
}
