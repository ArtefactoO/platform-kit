# Record an authenticated change

An audit event answers who performed an action, which resource it affected and how it ended. Pass the actor from [auth.Require](auth.md#route-policy-and-logout) and a [request ID](requestid.md) from the current context. A worker can supply an operation ID instead.

This example constructs an event for turning on a feature. Call it after checking the actor's permission and confirming that the previous value was false.

```go
package features

import (
	"context"

	"github.com/ArtefactoO/platform-kit/audit"
	"github.com/ArtefactoO/platform-kit/auth"
	"github.com/ArtefactoO/platform-kit/requestid"
)

func RecordEnable(ctx context.Context, writer audit.Writer, actor auth.Actor, id string) error {
	return audit.Write(ctx, writer, audit.Event{
		Actor:     actor,
		Action:    "feature.enable",
		Target:    audit.Target{Type: "feature", ID: id},
		Reason:    "scheduled_change",
		Result:    audit.Succeeded,
		RequestID: requestid.FromContext(ctx),
		Diff: []audit.Change{
			{Field: "enabled", Before: audit.Bool(false), After: audit.Bool(true)},
		},
	})
}
```

`audit.Write` validates before calling `Writer.Append`. An incomplete event returns `audit.ErrInvalidEvent`. Storage errors propagate to the caller. For a database operation, pass a writer bound to the same transaction and roll back if the audit write fails. See the [PostgreSQL example](audit-postgres.md).

## Event fields

- Use `audit.Succeeded`, `audit.Rejected` or `audit.Failed` for the outcome. A rollback removes any event written in that transaction. Record an independent rejection in its own transaction if you need it to survive.
- Supply at least one of `RequestID` and `OperationID`. The target ID and any supplied correlation IDs must be nonempty, free of control characters and surrounding whitespace, and at most 512 bytes.
- Actions, target types, optional reason codes, field names and labels start with an ASCII letter. They may contain up to 64 characters, including digits, dots, underscores and hyphens.
- Include each changed field once. Use `audit.Bool`, `audit.Int` or `audit.Label` for approved values. A zero `audit.Value{}` represents JSON null. Identical before and after values fail validation.

Choose fields and labels from an application allowlist. Syntax validation alone cannot tell whether a value contains a credential. The [validation tests](../../audit/audit_test.go) show which events reach the writer.

[Package index](../../README.md#package-guides)
