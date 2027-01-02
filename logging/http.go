package logging

import (
	"bufio"
	"log/slog"
	"net"
	"net/http"
	"time"

	"github.com/ArtefactoO/platform-kit/requestid"
)

// HTTP logs the ServeMux pattern, status, and elapsed time. Mount it above
// the mux to observe the matched pattern, and inside requestid.Middleware to
// include the request ID. Normal GET and HEAD probe requests are skipped.
// A hijacked response without a written HTTP status records zero.
func HTTP(logger *slog.Logger, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if (r.Method == http.MethodGet || r.Method == http.MethodHead) && probe(r.URL.Path) {
			next.ServeHTTP(w, r)
			return
		}
		start := time.Now()
		recorder := &response{ResponseWriter: w}
		finished := false
		defer func() {
			status := recorder.status
			if status == 0 && !recorder.hijacked {
				status = http.StatusOK
				if !finished {
					status = http.StatusInternalServerError
				}
			}
			attrs := []slog.Attr{
				slog.String("pattern", r.Pattern),
				slog.Int("status", status),
				slog.Duration("duration", time.Since(start)),
			}
			if id := requestid.FromContext(r.Context()); id != "" {
				attrs = append(attrs, slog.String(requestIDKey, id))
			}
			logger.LogAttrs(r.Context(), slog.LevelInfo, "http request", attrs...)
		}()
		next.ServeHTTP(wrapResponse(recorder), r)
		finished = true
	})
}

func probe(path string) bool {
	switch path {
	case "/health", "/healthz", "/livez", "/readyz":
		return true
	default:
		return false
	}
}

type response struct {
	http.ResponseWriter
	status   int
	hijacked bool
}

func (w *response) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (w *response) WriteHeader(status int) {
	if w.status == 0 && (status >= 200 || status == http.StatusSwitchingProtocols) {
		w.status = status
	}
	w.ResponseWriter.WriteHeader(status)
}

func (w *response) Write(data []byte) (int, error) {
	w.markOK()
	return w.ResponseWriter.Write(data)
}

func (w *response) markOK() {
	if w.status == 0 && !w.hijacked {
		w.status = http.StatusOK
	}
}

type responseFlush struct{ response *response }

func (f responseFlush) Flush() { _ = f.FlushError() }

func (f responseFlush) FlushError() error {
	f.response.markOK()
	return http.NewResponseController(f.response.ResponseWriter).Flush()
}

type responseHijack struct{ response *response }

func (h responseHijack) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	conn, rw, err := http.NewResponseController(h.response.ResponseWriter).Hijack()
	if err == nil {
		h.response.hijacked = true
	}
	return conn, rw, err
}

func wrapResponse(w *response) http.ResponseWriter {
	var flush, hijack bool
	for underlying := w.ResponseWriter; underlying != nil; {
		_, hasFlush := underlying.(http.Flusher)
		_, hasFlushError := underlying.(interface{ FlushError() error })
		_, hasHijack := underlying.(http.Hijacker)
		flush = flush || hasFlush || hasFlushError
		hijack = hijack || hasHijack
		unwrapper, ok := underlying.(interface{ Unwrap() http.ResponseWriter })
		if !ok {
			break
		}
		underlying = unwrapper.Unwrap()
	}
	switch {
	case flush && hijack:
		return struct {
			*response
			responseFlush
			responseHijack
		}{w, responseFlush{w}, responseHijack{w}}
	case flush:
		return struct {
			*response
			responseFlush
		}{w, responseFlush{w}}
	case hijack:
		return struct {
			*response
			responseHijack
		}{w, responseHijack{w}}
	default:
		return w
	}
}
