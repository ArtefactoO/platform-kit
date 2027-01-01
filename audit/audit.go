// Package audit validates and records structured application audit events.
package audit

import (
	"context"
	"encoding/json"
	"errors"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/ArtefactoO/platform-kit/auth"
)

// Result describes the disposition of an audited operation.
type Result string

const (
	// Succeeded means the operation completed.
	Succeeded Result = "succeeded"
	// Rejected means policy or validation denied the operation.
	Rejected Result = "rejected"
	// Failed means an error prevented completion.
	Failed Result = "failed"
)

// Target is an application-defined resource kind and identifier.
type Target struct {
	Type string `json:"type"`
	ID   string `json:"id"`
}

// Event contains approved audit metadata. Action and Reason are domain codes.
// RequestID and OperationID are optional individually; at least one is required.
type Event struct {
	Actor       auth.Actor `json:"actor"`
	Action      string     `json:"action"`
	Target      Target     `json:"target"`
	Reason      string     `json:"reason,omitempty"`
	Result      Result     `json:"result"`
	RequestID   string     `json:"request_id,omitempty"`
	OperationID string     `json:"operation_id,omitempty"`
	Diff        []Change   `json:"diff,omitempty"`
}

// Change records the before and after values for an approved domain field.
type Change struct {
	Field  string `json:"field"`
	Before Value  `json:"before"`
	After  Value  `json:"after"`
}

// Value holds a JSON boolean, integer, symbolic domain label, or null.
// The zero value represents null. Choose label values from a domain allowlist;
// raw input, credentials and personal information do not belong in audit diffs.
type Value struct{ scalar any }

// Bool returns a boolean diff value.
func Bool(value bool) Value { return Value{scalar: value} }

// Int returns an integer diff value.
func Int(value int64) Value { return Value{scalar: value} }

// Label returns a diff value for a predefined domain label such as "enabled".
func Label(value string) Value { return Value{scalar: value} }

// MarshalJSON encodes a validated scalar audit value.
func (v Value) MarshalJSON() ([]byte, error) {
	if !v.valid() {
		return nil, ErrInvalidEvent
	}
	return json.Marshal(v.scalar)
}

func (v Value) valid() bool {
	label, ok := v.scalar.(string)
	return !ok || code.MatchString(label)
}

var code = regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9._-]{0,63}$`)

// ErrInvalidEvent identifies incomplete or unsupported audit metadata.
var ErrInvalidEvent = errors.New("audit: invalid event")

// Validate checks event shape without including the event data in errors.
func (e Event) Validate() error {
	if !e.Actor.Valid() || !code.MatchString(e.Action) ||
		!code.MatchString(e.Target.Type) || !identifier(e.Target.ID) ||
		(e.Reason != "" && !code.MatchString(e.Reason)) ||
		(e.RequestID == "" && e.OperationID == "") ||
		(e.RequestID != "" && !identifier(e.RequestID)) ||
		(e.OperationID != "" && !identifier(e.OperationID)) {
		return ErrInvalidEvent
	}
	switch e.Result {
	case Succeeded, Rejected, Failed:
	default:
		return ErrInvalidEvent
	}
	fields := make(map[string]struct{}, len(e.Diff))
	for _, change := range e.Diff {
		_, duplicate := fields[change.Field]
		if duplicate || !code.MatchString(change.Field) || !change.Before.valid() || !change.After.valid() ||
			change.Before == change.After {
			return ErrInvalidEvent
		}
		fields[change.Field] = struct{}{}
	}
	return nil
}

func identifier(value string) bool {
	return value != "" && len(value) <= 512 && utf8.ValidString(value) &&
		strings.TrimSpace(value) == value && strings.IndexFunc(value, unicode.IsControl) == -1
}

// Writer appends an event using the transaction chosen by the caller.
type Writer interface {
	Append(ctx context.Context, event Event) error
}

// Write validates and appends the event. The caller owns commit and rollback.
func Write(ctx context.Context, writer Writer, event Event) error {
	if err := event.Validate(); err != nil {
		return err
	}
	return writer.Append(ctx, event)
}
