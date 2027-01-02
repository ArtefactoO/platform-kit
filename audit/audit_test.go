package audit_test

import (
	"context"
	"encoding/json"
	"errors"
	"testing"

	"github.com/ArtefactoO/platform-kit/audit"
	"github.com/ArtefactoO/platform-kit/auth"
)

type writer struct {
	event audit.Event
	calls int
	err   error
}

func (w *writer) Append(_ context.Context, event audit.Event) error {
	w.event = event
	w.calls++
	return w.err
}

func TestWriteValidatesBeforeAppending(t *testing.T) {
	event := audit.Event{
		Actor:  auth.Actor{Issuer: "local", Subject: "operator", Type: auth.Person, Method: auth.SessionMethod},
		Action: "feature.update", Target: audit.Target{Type: "feature", ID: "feature-1"},
		Reason: "scheduled_change", Result: audit.Succeeded, RequestID: "req-1", OperationID: "op-1",
		Diff: []audit.Change{
			{Field: "enabled", Before: audit.Bool(false), After: audit.Bool(true)},
			{Field: "limit", After: audit.Int(40)},
			{Field: "mode", Before: audit.Label("manual"), After: audit.Label("automatic")},
		},
	}
	w := &writer{err: errors.New("db write failed")}
	if err := audit.Write(t.Context(), w, event); err != w.err || w.calls != 1 || w.event.OperationID != "op-1" {
		t.Fatalf("unexpected write: %v, %d", err, w.calls)
	}
	diff, err := json.Marshal(w.event.Diff)
	if err != nil || string(diff) != `[{"field":"enabled","before":false,"after":true},{"field":"limit","before":null,"after":40},{"field":"mode","before":"manual","after":"automatic"}]` {
		t.Fatalf("unexpected encoded diff: %s (%v)", diff, err)
	}
	event.Diff[2].After = audit.Label("raw multiline\ntext")
	if err := audit.Write(t.Context(), w, event); !errors.Is(err, audit.ErrInvalidEvent) || w.calls != 1 {
		t.Fatalf("invalid value reached writer: %v, %d", err, w.calls)
	}
	event.Diff = append(event.Diff[:2], event.Diff[0])
	if err := event.Validate(); !errors.Is(err, audit.ErrInvalidEvent) {
		t.Fatalf("duplicate diff field accepted: %v", err)
	}
	event.Diff = nil
	event.RequestID, event.OperationID = "", ""
	if err := event.Validate(); !errors.Is(err, audit.ErrInvalidEvent) {
		t.Fatalf("event without correlation accepted: %v", err)
	}
}
