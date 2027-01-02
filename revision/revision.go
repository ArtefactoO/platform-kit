// Package revision defines a profile for HTTP conditional writes. Updates
// require one strong decimal If-Match tag. Creates require If-None-Match: *.
// Weak tags, lists, and If-Match: * are outside this profile. Use these checks
// on write routes and make the update/delete compare-and-swap or the create
// insert-if-absent atomic in storage. Treat a lost precondition race as 412.
package revision

import (
	"net/http"
	"strconv"
	"strings"

	"github.com/ArtefactoO/platform-kit/problem"
)

// Failure is an HTTP precondition or write failure.
type Failure int

const (
	// Required means the required precondition header is absent.
	Required Failure = http.StatusPreconditionRequired
	// Invalid means the supplied header is outside the profile.
	Invalid Failure = http.StatusBadRequest
	// Failed means the supplied precondition is false at the time of the write.
	Failed Failure = http.StatusPreconditionFailed
	// Conflict represents a separate domain conflict after preconditions pass.
	Conflict Failure = http.StatusConflict
)

func (f Failure) Error() string { return http.StatusText(int(f)) }

// Problem converts the failure to its standard HTTP problem.
func (f Failure) Problem() problem.Problem { return problem.New(int(f), "", "") }

// ETag formats a revision as a strong entity tag. The caller must change the
// revision whenever the selected representation changes.
func ETag(revision uint64) string {
	return `"` + strconv.FormatUint(revision, 10) + `"`
}

// IfMatch checks the update precondition against the current revision.
// exists distinguishes an absent resource from an existing revision of zero.
func IfMatch(r *http.Request, current uint64, exists bool) error {
	value, err := singleHeader(r.Header, "If-Match", "If-None-Match")
	if err != nil {
		return err
	}
	if len(value) < 3 || value[0] != '"' || value[len(value)-1] != '"' {
		return Invalid
	}
	expected, err := strconv.ParseUint(value[1:len(value)-1], 10, 64)
	if err != nil || value != ETag(expected) {
		return Invalid
	}
	if !exists || expected != current {
		return Failed
	}
	return nil
}

// IfNoneMatch checks the create-only precondition.
func IfNoneMatch(r *http.Request, exists bool) error {
	value, err := singleHeader(r.Header, "If-None-Match", "If-Match")
	if err != nil {
		return err
	}
	if value != "*" {
		return Invalid
	}
	if exists {
		return Failed
	}
	return nil
}

func singleHeader(h http.Header, name, incompatible string) (string, error) {
	values := h.Values(name)
	if len(h.Values(incompatible)) != 0 || len(values) > 1 {
		return "", Invalid
	}
	if len(values) == 0 {
		return "", Required
	}
	return strings.Trim(values[0], " \t"), nil
}
