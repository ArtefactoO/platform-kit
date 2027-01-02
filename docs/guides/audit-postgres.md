# Commit a change and its audit event together

The PostgreSQL adapter writes to `audit_events` through a caller-owned `pgx.Tx`. If the event fails validation or the insert fails, the business change must roll back too.

## Prepare the database

Apply the [audit schema](../../audit/postgres/schema.sql) once with your migration tool. The same SQL is embedded in `postgres.Schema`. The writer uses the table on the connection's search path. The application role needs permission to insert events.

For the example, use a disposable database with the audit schema and this table.

```sql
CREATE TABLE features (
    id text PRIMARY KEY,
    enabled boolean NOT NULL DEFAULT false
);

INSERT INTO features (id) VALUES ('preview');
```

## Enable a feature

Pass an authorized actor and the request context from [requestid.Middleware](requestid.md). The function changes only a disabled feature. The conditional update guarantees the recorded transition from false to true.

```go
package features

import (
	"context"

	"github.com/ArtefactoO/platform-kit/audit"
	"github.com/ArtefactoO/platform-kit/audit/postgres"
	"github.com/ArtefactoO/platform-kit/auth"
	"github.com/ArtefactoO/platform-kit/requestid"
	"github.com/jackc/pgx/v5"
)

func Enable(ctx context.Context, conn *pgx.Conn, actor auth.Actor, id string) error {
	return pgx.BeginFunc(ctx, conn, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx,
			"UPDATE features SET enabled = true WHERE id = $1 AND NOT enabled", id)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return nil
		}

		return audit.Write(ctx, postgres.Writer{Tx: tx}, audit.Event{
			Actor:     actor,
			Action:    "feature.enable",
			Target:    audit.Target{Type: "feature", ID: id},
			Result:    audit.Succeeded,
			RequestID: requestid.FromContext(ctx),
			Diff: []audit.Change{
				{Field: "enabled", Before: audit.Bool(false), After: audit.Bool(true)},
			},
		})
	})
}
```

`pgx.BeginFunc` commits when the callback returns nil and rolls back on error. The example treats a missing or already enabled feature as a no-op. If you already have a transaction, pass it directly to the writer.

## Verify the outcome

Call `Enable` with ID `preview` twice, then run this query.

```sql
SELECT f.enabled, count(a.id) AS events
FROM features AS f
LEFT JOIN audit_events AS a
  ON a.target_type = 'feature' AND a.target_id = f.id
 AND a.action = 'feature.enable'
WHERE f.id = 'preview'
GROUP BY f.enabled;
```

Expect `true` and one event. To check rollback, start with a fresh disabled row and call the function with a context that has no request ID. This example supplies no operation ID, so [audit validation](audit.md#event-fields) returns `audit.ErrInvalidEvent`. The feature stays disabled and the event count stays at zero.

[Package index](../../README.md#package-guides)
