// Command service demonstrates a conditional update entirely in memory.
package main

import (
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"unicode/utf8"

	"github.com/ArtefactoO/platform-kit/logging"
	"github.com/ArtefactoO/platform-kit/problem"
	"github.com/ArtefactoO/platform-kit/requestid"
	"github.com/ArtefactoO/platform-kit/revision"
)

type message struct {
	mu      sync.Mutex
	text    string
	version uint64
}

func routes(logger *slog.Logger) http.Handler {
	m := &message{text: "hello", version: 1}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /message", m.read)
	mux.HandleFunc("PUT /message", m.replace)
	return requestid.Middleware(logging.HTTP(logger, mux))
}

func (m *message) read(w http.ResponseWriter, r *http.Request) {
	m.mu.Lock()
	text, version := m.text, m.version
	m.mu.Unlock()
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("ETag", revision.ETag(version))
	_, _ = io.WriteString(w, text)
}

func (m *message) replace(w http.ResponseWriter, r *http.Request) {
	data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 256))
	if err != nil || len(data) == 0 || !utf8.Valid(data) {
		problem.Write(w, r, problem.New(http.StatusBadRequest, "invalid_message", "Send 1 to 256 bytes of UTF-8 text."))
		return
	}

	// Keep the comparison and write under the same lock.
	m.mu.Lock()
	err = revision.IfMatch(r, m.version, true)
	if err == nil {
		m.text = string(data)
		m.version++
	}
	m.mu.Unlock()
	if failure, ok := errors.AsType[revision.Failure](err); ok {
		problem.Write(w, r, failure.Problem())
		return
	}
	if err != nil {
		problem.Write(w, r, problem.New(http.StatusInternalServerError, "", ""))
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func main() {
	logger, err := logging.New("example")
	if err != nil {
		panic(err)
	}
	handler := routes(logger)
	first := httptest.NewRecorder()
	handler.ServeHTTP(first, httptest.NewRequest("GET", "/message", nil))
	tag := first.Header().Get("ETag")
	fmt.Println("GET", first.Code, tag)
	for _, text := range []string{"updated", "stale"} {
		req := httptest.NewRequest("PUT", "/message", strings.NewReader(text))
		req.Header.Set("If-Match", tag)
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, req)
		fmt.Println("PUT", response.Code, response.Body.String())
	}
}
