package logging

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/ArtefactoO/platform-kit/requestid"
)

func TestLoggerRedactsNestedData(t *testing.T) {
	var output bytes.Buffer
	type payload struct {
		ClientSecret string `json:"renamed"`
		Name         string `json:"name"`
	}
	cyclic := map[string]any{}
	cyclic["self"] = cyclic
	logger := newLogger(slog.NewJSONHandler(&output, nil), "test")
	logger = logger.With(slog.Group("bound", slog.String("set-cookie", "hidden")))
	handler := requestid.Middleware(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		logger.InfoContext(r.Context(), "event", "request_id", "forged", "apiKey", "hidden",
			"database_url", "hidden", "dsn", "hidden",
			"attempt", struct{ Verifier, Nonce string }{"hidden", "hidden"},
			"payload", []any{map[string]any{"ACCESS_TOKEN": "hidden", "value": &payload{"hidden", "visible"}}},
			"failure", errors.New("hidden"), "err", "hidden", "cyclic", cyclic)
		logger.WithGroup("credentials").With("plain", "hidden").InfoContext(r.Context(), "group", "plain", "hidden")
	}))
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/", nil))

	raw := output.String()
	if strings.Contains(raw, "hidden") || strings.Contains(raw, "forged") || !strings.Contains(raw, "visible") ||
		!strings.Contains(raw, "[REDACTED]") || !strings.Contains(raw, "[ERROR]") {
		t.Fatalf("unsafe or incomplete log: %s", raw)
	}
	decoder := json.NewDecoder(&output)
	for range 2 {
		var record map[string]any
		if err := decoder.Decode(&record); err != nil {
			t.Fatal(err)
		}
		if record["request_id"] != w.Header().Get(requestid.Header) || record["component"] != "test" {
			t.Fatalf("missing metadata: %v", record)
		}
	}
}

func TestNewLevel(t *testing.T) {
	t.Setenv("LOG_LEVEL", "debug")
	logger, err := New("test")
	if err != nil || !logger.Enabled(t.Context(), slog.LevelDebug) {
		t.Fatalf("debug level disabled: %v", err)
	}
	t.Setenv("LOG_LEVEL", "malformed")
	if _, err := New("test"); err == nil {
		t.Fatal("accepted invalid level")
	}
}

func TestHTTPLogsPatternAndSkipsProbes(t *testing.T) {
	var output bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&output, nil))
	mux := http.NewServeMux()
	mux.HandleFunc("GET /accounts/{id}", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusCreated)
	})
	mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})
	handler := requestid.Middleware(HTTP(logger, mux))
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/accounts/private?token=hidden", nil))
	handler.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/readyz", nil))
	if strings.Contains(output.String(), "private") || strings.Contains(output.String(), "hidden") {
		t.Fatalf("raw path or query in log: %s", &output)
	}
	decoder := json.NewDecoder(&output)
	var record map[string]any
	if err := decoder.Decode(&record); err != nil {
		t.Fatal(err)
	}
	if record["pattern"] != "GET /accounts/{id}" || record["status"] != float64(201) ||
		record["duration"] == nil || record["request_id"] != w.Header().Get(requestid.Header) {
		t.Fatalf("unexpected record: %v", record)
	}
	if err := decoder.Decode(&record); err != io.EOF {
		t.Fatal("probe generated an access record")
	}
}

type basicResponse struct{ http.ResponseWriter }

type hijacker struct{ http.ResponseWriter }

func (h hijacker) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	conn, peer := net.Pipe()
	_ = peer.Close()
	return conn, nil, nil
}

func TestHTTPWriterCapabilities(t *testing.T) {
	logger := slog.New(slog.DiscardHandler)
	for _, test := range []struct {
		name          string
		response      http.ResponseWriter
		flush, hijack bool
	}{
		{name: "basic", response: basicResponse{httptest.NewRecorder()}},
		{name: "sse", response: httptest.NewRecorder(), flush: true},
		{name: "hijack", response: hijacker{httptest.NewRecorder()}, hijack: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			handler := HTTP(logger, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				_, flusher := w.(http.Flusher)
				_, hijacker := w.(http.Hijacker)
				if flusher != test.flush || hijacker != test.hijack {
					t.Fatalf("unexpected capabilities: flush=%t hijack=%t", flusher, hijacker)
				}
				ctrl := http.NewResponseController(w)
				if test.flush {
					if err := ctrl.Flush(); err != nil || !test.response.(*httptest.ResponseRecorder).Flushed {
						t.Fatalf("flush was not forwarded: %v", err)
					}
				}
				if test.hijack {
					conn, _, err := ctrl.Hijack()
					if err != nil {
						t.Fatal(err)
					}
					_ = conn.Close()
				}
			}))
			handler.ServeHTTP(test.response, httptest.NewRequest(http.MethodGet, "/", nil))
		})
	}
}
