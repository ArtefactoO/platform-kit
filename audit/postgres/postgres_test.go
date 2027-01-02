package postgres_test

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/ArtefactoO/platform-kit/audit"
	"github.com/ArtefactoO/platform-kit/audit/postgres"
	"github.com/ArtefactoO/platform-kit/auth"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

type transaction struct {
	pgx.Tx
	query string
	args  []any
	ctx   context.Context
	err   error
}

func (tx *transaction) Exec(ctx context.Context, query string, args ...any) (pgconn.CommandTag, error) {
	tx.query, tx.args, tx.ctx = query, args, ctx
	return pgconn.CommandTag{}, tx.err
}

func TestWriterAppendsWithCallerTransaction(t *testing.T) {
	tx := &transaction{err: errors.New("transaction failed")}
	w := postgres.Writer{Tx: tx}
	event := audit.Event{
		Actor:  auth.Actor{Issuer: "local", Subject: "automation", Type: auth.Service, Method: auth.APIKeyMethod},
		Action: "resource.create", Target: audit.Target{Type: "resource", ID: "resource-'1"},
		Result: audit.Succeeded, OperationID: "operation-1",
	}
	ctx := t.Context()
	if err := w.Append(ctx, event); !errors.Is(err, tx.err) {
		t.Fatalf("transaction error was not forwarded: %v", err)
	}
	if len(tx.args) != 12 || tx.ctx != ctx || !strings.Contains(tx.query, "$12::jsonb") ||
		strings.Contains(tx.query, event.Target.ID) || tx.args[6] != event.Target.ID ||
		tx.args[10] != event.OperationID || string(tx.args[11].([]byte)) != "[]" {
		t.Fatalf("unexpected insert: %q, %v", tx.query, tx.args)
	}
	if !strings.Contains(postgres.Schema, "CREATE TABLE audit_events") {
		t.Fatal("audit schema was not embedded")
	}
	tx.query = ""
	event.Result = ""
	if err := w.Append(ctx, event); !errors.Is(err, audit.ErrInvalidEvent) || tx.query != "" {
		t.Fatalf("invalid event reached database: %v", err)
	}
}
