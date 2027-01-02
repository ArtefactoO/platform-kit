# Log HTTP requests as JSON

[logging.New](../../logging/logging.go) returns a `*slog.Logger` that writes JSON to stdout. Pass a component name so that an API and a worker can share a log stream. `LOG_LEVEL` defaults to `INFO`. An invalid level returns an error during setup.

```go
package main

import (
	"log"
	"net/http"
	"net/http/httptest"

	"github.com/ArtefactoO/platform-kit/logging"
	"github.com/ArtefactoO/platform-kit/requestid"
)

func main() {
	logger, err := logging.New("catalog")
	if err != nil {
		log.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /items/{id}", func(w http.ResponseWriter, r *http.Request) {
		logger.InfoContext(r.Context(), "item read", "item_id", r.PathValue("id"))
		w.WriteHeader(http.StatusNoContent)
	})
	handler := requestid.Middleware(logging.HTTP(logger, mux))
	handler.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", "/items/42", nil))
}
```

At `INFO` this prints two records with the same `request_id`. The handler logs `item_id`. The middleware logs `pattern` as `GET /items/{id}`, status 204 and `duration` in nanoseconds. Register [authorization](auth.md) on the route inside the mux so that rejected requests also have a matched pattern.

## What appears in the logs

- Use fixed messages and pass approved fields as structured attributes. Redaction checks keys, including nested fields and groups. It can't remove secrets embedded in message text or an arbitrary string.
- Fields such as `password`, `authorization`, `cookie`, `token` and `dsn` are masked. Error values and fields named `err` or `error` are suppressed. Log a safe category such as `failure_kind` to distinguish failures.
- The [HTTP middleware](../../logging/http.go) skips GET and HEAD requests to `/health`, `/healthz`, `/livez` and `/readyz`. It logs at `INFO` when a handler exits. A long-running stream produces its record on completion.
- The wrapper preserves flushing and hijacking when the underlying writer supports them. A hijacked connection with no recorded status has status 0.

[Package index](../../README.md#package-guides)
