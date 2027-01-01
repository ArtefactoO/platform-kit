package problem_test

import (
	"encoding/json"
	"errors"
	"math"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/ArtefactoO/platform-kit/problem"
	"github.com/ArtefactoO/platform-kit/requestid"
)

func TestWriteExtensionsAndRequestID(t *testing.T) {
	p := problem.New(422, "customer.limit_reached", "Limit reached.")
	cycle := map[string]any{}
	cycle["self"] = cycle
	p.Extensions = map[string]any{
		"status": 200, "detail": "overwritten", "title": "overwritten",
		"request_id": "forged", "instance": "/forged", "code": "forged",
		"errors": []any{map[string]any{"field": "limit"}},
		"raw":    errors.New("internal"), "nan": math.NaN(), "cycle": cycle,
	}
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/private?token=hidden", nil)
	requestid.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		problem.Write(w, r, p)
	})).ServeHTTP(w, r)
	if w.Code != 422 || w.Header().Get("Content-Type") != "application/problem+json" ||
		w.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("unexpected response: %d %v", w.Code, w.Header())
	}
	var body map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body["type"] != "about:blank" || body["title"] != http.StatusText(422) ||
		body["status"] != float64(422) || body["code"] != "customer.limit_reached" ||
		body["request_id"] != w.Header().Get(requestid.Header) || body["detail"] != "Limit reached." ||
		body["errors"] == nil {
		t.Fatalf("unexpected problem: %v", body)
	}
	for _, key := range []string{"instance", "raw", "nan", "cycle"} {
		if _, ok := body[key]; ok {
			t.Errorf("unexpected field %q", key)
		}
	}
}

func TestWriteSafeServerErrorAndHead(t *testing.T) {
	p := problem.New(503, "domain_unavailable", "private detail")
	p.Type = "https://private.example/problem"
	p.Title = "private title"
	p.Instance = "/private"
	p.Extensions = map[string]any{"backend": "private"}
	w := httptest.NewRecorder()
	problem.Write(w, httptest.NewRequest(http.MethodGet, "/", nil), p)
	if w.Code != 503 || strings.Contains(w.Body.String(), "private") ||
		!strings.Contains(w.Body.String(), "domain_unavailable") {
		t.Fatalf("unexpected server problem: %d %s", w.Code, w.Body)
	}
	w = httptest.NewRecorder()
	problem.Write(w, httptest.NewRequest(http.MethodHead, "/", nil), problem.Problem{Status: 200})
	if w.Code != 500 || w.Body.Len() != 0 {
		t.Fatalf("unexpected HEAD problem: %d %s", w.Code, w.Body)
	}
}
