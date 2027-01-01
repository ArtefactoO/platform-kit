package requestid_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/ArtefactoO/platform-kit/requestid"
)

func TestMiddlewareCreatesFreshID(t *testing.T) {
	if requestid.FromContext(context.Background()) != "" {
		t.Fatal("unexpected request ID outside middleware")
	}
	handler := requestid.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := requestid.FromContext(r.Context())
		if id == "" || id != w.Header().Get(requestid.Header) || id == "inbound" {
			t.Fatalf("unexpected generated ID %q", id)
		}
	}))
	seen := make(map[string]bool)
	for range 2 {
		r := httptest.NewRequest(http.MethodGet, "/", nil)
		r.Header.Set(requestid.Header, "inbound")
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		id := w.Header().Get(requestid.Header)
		if seen[id] {
			t.Fatalf("request ID reused: %q", id)
		}
		seen[id] = true
	}
}
