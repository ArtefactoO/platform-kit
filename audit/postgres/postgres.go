// Package postgres adapts a caller-owned pgx transaction to audit.Writer.
package postgres

import (
	"context"
	_ "embed"
	"encoding/json"

	"github.com/ArtefactoO/platform-kit/audit"
	"github.com/jackc/pgx/v5"
)

// Schema is the SQL migration to install explicitly before using Writer.
//
//go:embed schema.sql
var Schema string

// Writer appends events using the caller's transaction. Pass the same
// transaction used for the operation being audited.
type Writer struct{ Tx pgx.Tx }

const insertEvent = `
INSERT INTO audit_events (
	actor_issuer, actor_subject, actor_type, actor_method, action, target_type,
	target_id, reason, result, request_id, operation_id, diff
) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12::jsonb)
`

// Append validates and inserts an event without managing the transaction.
func (w Writer) Append(ctx context.Context, event audit.Event) error {
	if err := event.Validate(); err != nil {
		return err
	}
	diff := event.Diff
	if len(diff) == 0 {
		diff = []audit.Change{}
	}
	encoded, err := json.Marshal(diff)
	if err != nil {
		return err
	}
	_, err = w.Tx.Exec(ctx, insertEvent,
		event.Actor.Issuer, event.Actor.Subject, string(event.Actor.Type), string(event.Actor.Method),
		event.Action, event.Target.Type, event.Target.ID, event.Reason, string(event.Result),
		event.RequestID, event.OperationID, encoded)
	return err
}
