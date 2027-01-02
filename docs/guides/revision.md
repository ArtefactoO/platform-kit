# Prevent a stale write

Return a strong ETag with the representation. A client editing revision 7 sends `If-Match: "7"`. If another writer has already stored revision 8, reject the stale change and let the client reload the resource before trying again.

```go
package main

import (
	"errors"
	"fmt"
	"net/http/httptest"

	"github.com/ArtefactoO/platform-kit/revision"
)

func main() {
	req := httptest.NewRequest("PUT", "/message", nil)
	req.Header.Set("If-Match", revision.ETag(7))
	err := revision.IfMatch(req, 8, true)
	if failure, ok := errors.AsType[revision.Failure](err); ok {
		p := failure.Problem()
		fmt.Println(p.Status, p.Code)
	}
}
```

This prints `412 precondition_failed`. The last argument to `IfMatch` indicates whether the resource exists. Revision zero is valid for an existing resource.

## Choose a condition

| Operation | Request header | Check |
| --- | --- | --- |
| Create at a known URL | `If-None-Match: *` | `revision.IfNoneMatch(r, exists)` |
| Update or delete | `If-Match: "7"` | `revision.IfMatch(r, current, exists)` |

The [parser](../../revision/revision.go) accepts one quoted, canonical unsigned decimal tag for updates. Weak tags, lists, multiple conditions and `If-Match: *` fall outside this profile.

| Status | Meaning |
| --- | --- |
| 428 | Required condition missing |
| 400 | Invalid or incompatible headers |
| 412 | Condition failed, including a lost race at write time |
| 409 | Separate application conflict, represented by `revision.Conflict` |

Pass `failure.Problem()` to [problem.Write](problem.md) to return the corresponding response.

## Keep the comparison and write atomic

The [message handler](../../examples/service/main.go) holds one mutex while it checks and updates the revision. In PostgreSQL, include the checked version in the write itself.

```sql
UPDATE messages
SET body = $1, version = version + 1
WHERE id = $2 AND version = $3
RETURNING version;
```

Bind `$3` to the same revision that passed `IfMatch`. If the row changed or disappeared before this statement, it returns no rows. Report the failed precondition. For creates, enforce a unique key and handle a competing insert. Change the ETag whenever the selected representation changes.

Run `go test ./examples/service -run TestOneWriterPerRevision` from the repository root to exercise two writers with the same ETag.

[Package index](../../README.md#package-guides)
