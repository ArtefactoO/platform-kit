package revision_test

import (
	"math"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/ArtefactoO/platform-kit/revision"
)

func TestIfMatchProfile(t *testing.T) {
	for _, test := range []struct {
		name   string
		values []string
		exists bool
		want   error
	}{
		{name: "missing", exists: true, want: revision.Required},
		{name: "empty", values: []string{""}, exists: true, want: revision.Invalid},
		{name: "match", values: []string{` "7" `}, exists: true},
		{name: "mismatch", values: []string{`"8"`}, exists: true, want: revision.Failed},
		{name: "absent", values: []string{`"7"`}, want: revision.Failed},
		{name: "weak", values: []string{`W/"7"`}, exists: true, want: revision.Invalid},
		{name: "wildcard", values: []string{"*"}, exists: true, want: revision.Invalid},
		{name: "duplicate", values: []string{`"7"`, `"7"`}, exists: true, want: revision.Invalid},
		{name: "list", values: []string{`"7", "8"`}, exists: true, want: revision.Invalid},
		{name: "noncanonical", values: []string{`"07"`}, exists: true, want: revision.Invalid},
		{name: "overflow", values: []string{`"18446744073709551616"`}, exists: true, want: revision.Invalid},
	} {
		t.Run(test.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodPatch, "/", nil)
			for _, value := range test.values {
				r.Header.Add("If-Match", value)
			}
			if err := revision.IfMatch(r, 7, test.exists); err != test.want {
				t.Fatalf("got %v, want %v", err, test.want)
			}
		})
	}
	r := httptest.NewRequest(http.MethodPatch, "/", nil)
	r.Header.Set("If-Match", revision.ETag(math.MaxUint64))
	if err := revision.IfMatch(r, math.MaxUint64, true); err != nil {
		t.Fatal(err)
	}
}

func TestIfNoneMatchProfile(t *testing.T) {
	r := httptest.NewRequest(http.MethodPut, "/", nil)
	if err := revision.IfNoneMatch(r, false); err != revision.Required {
		t.Fatal(err)
	}
	r.Header.Set("If-None-Match", revision.ETag(1))
	if err := revision.IfNoneMatch(r, false); err != revision.Invalid {
		t.Fatal(err)
	}
	r.Header.Set("If-None-Match", "*")
	if err := revision.IfNoneMatch(r, false); err != nil {
		t.Fatal(err)
	}
	if err := revision.IfNoneMatch(r, true); err != revision.Failed {
		t.Fatal(err)
	}
	r.Header.Set("If-Match", revision.ETag(1))
	if err := revision.IfNoneMatch(r, false); err != revision.Invalid {
		t.Fatal(err)
	}
	if err := revision.IfMatch(r, 1, true); err != revision.Invalid {
		t.Fatal(err)
	}
	if p := revision.Conflict.Problem(); p.Status != 409 || p.Code != "conflict" {
		t.Fatalf("unexpected conflict problem: %+v", p)
	}
}
