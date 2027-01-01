package main

import (
	"encoding/json"
	"log/slog"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestOneWriterPerRevision(t *testing.T) {
	handler := routes(slog.New(slog.DiscardHandler))
	first := httptest.NewRecorder()
	handler.ServeHTTP(first, httptest.NewRequest("GET", "/message", nil))
	tag := first.Header().Get("ETag")
	responses := make(chan *httptest.ResponseRecorder, 2)
	for _, text := range []string{"one", "two"} {
		go func() {
			req := httptest.NewRequest("PUT", "/message", strings.NewReader(text))
			req.Header.Set("If-Match", tag)
			w := httptest.NewRecorder()
			handler.ServeHTTP(w, req)
			responses <- w
		}()
	}
	count := map[int]int{}
	for range 2 {
		w := <-responses
		count[w.Code]++
		if w.Code == 412 {
			var p struct {
				RequestID string `json:"request_id"`
			}
			if err := json.Unmarshal(w.Body.Bytes(), &p); err != nil || p.RequestID == "" || p.RequestID != w.Header().Get("X-Request-ID") {
				t.Fatalf("missing request correlation: %s", w.Body)
			}
		}
	}
	if count[204] != 1 || count[412] != 1 {
		t.Fatalf("unexpected responses: %v", count)
	}
}
