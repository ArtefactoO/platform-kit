# Follow a request through a service

When a client reports an error, ask for the `X-Request-ID` response header. The [requestid middleware](../../requestid/requestid.go) generates a fresh ID for every request, even when the caller supplied one. The same value is available to handlers through `requestid.FromContext`.

Save this example as `main.go` in a module that depends on platform-kit and run `go run .`.

```go
package main

import (
	"fmt"
	"net/http"
	"net/http/httptest"

	"github.com/ArtefactoO/platform-kit/requestid"
)

func main() {
	handler := requestid.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, requestid.FromContext(r.Context()))
	}))

	req := httptest.NewRequest("GET", "/status", nil)
	req.Header.Set(requestid.Header, "client-value")
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	id := w.Header().Get(requestid.Header)
	fmt.Println(id != "", id == w.Body.String(), id != "client-value")
}
```

The output is `true true true`. The response body echoes the ID here to make the comparison visible.

## Where the ID travels

Wrap the [access logger](logging.md) in `requestid.Middleware`. Pass the request context to `InfoContext` and to any downstream function that needs the ID. [Problem responses](problem.md) read it from the request automatically.

For a queued operation, copy the ID into the job's metadata before the request ends. A new background context returns an empty string. Set an [audit](audit.md) event's `RequestID` explicitly, or use a stable `OperationID` to group work across requests.

[Package index](../../README.md#package-guides)
