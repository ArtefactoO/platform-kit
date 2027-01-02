# Send an HTTP problem

Use `problem.New` for a stable error code and a public explanation. [problem.Write](../../problem/problem.go) sets the HTTP status, `Content-Type: application/problem+json` and `Cache-Control: no-store`. Call it before writing any other part of the response.

```go
package main

import (
	"fmt"
	"net/http"
	"net/http/httptest"

	"github.com/ArtefactoO/platform-kit/problem"
	"github.com/ArtefactoO/platform-kit/requestid"
)

func main() {
	handler := requestid.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := problem.New(http.StatusUnprocessableEntity, "invalid_limit", "Choose a limit from 1 to 100.")
		p.Extensions = map[string]any{"field": "limit", "maximum": 100}
		problem.Write(w, r, p)
	}))
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, httptest.NewRequest("GET", "/items?limit=101", nil))
	fmt.Println(w.Code, w.Header().Get("Content-Type"))
	fmt.Print(w.Body.String())
}
```

Expect 422 and a JSON object with `code: "invalid_limit"`, `field: "limit"` and `maximum: 100`. The [request ID](requestid.md) also appears in the response header. A client can use the code for localization and the field to highlight the input.

## Choose public fields

`New` defaults to `about:blank` and the HTTP status title. An empty code selects a default such as `not_found` for 404. The library treats statuses outside 400–599 as 500.

Use JSON scalars, `[]any` and `map[string]any` in extensions. The writer ignores unsupported values, invalid names and attempts to replace reserved fields such as `status` or `request_id`. Extension names start with an ASCII letter and contain only letters, digits and underscores.

For 5xx responses the writer restores the standard type and title and omits detail, instance and extensions. **The code remains public.** Use a fixed code and keep internal errors out of all public fields. HEAD responses carry headers only.

See [RFC 9457](https://www.rfc-editor.org/rfc/rfc9457.html) and the [response tests](../../problem/problem_test.go).

[Package index](../../README.md#package-guides)
