// Package problem writes RFC 9457 HTTP error responses.
package problem

import (
	"encoding/json"
	"math"
	"net/http"
	"regexp"

	"github.com/ArtefactoO/platform-kit/requestid"
)

// Problem describes a public HTTP error. Detail and Extensions must contain
// only information the caller has approved for disclosure. Extensions accept
// JSON scalars, []any, and map[string]any. Server errors use the standard
// type and title and omit Detail, Instance, and Extensions.
type Problem struct {
	Type       string
	Title      string
	Status     int
	Detail     string
	Instance   string
	Code       string
	Extensions map[string]any
}

// New creates a problem with the standard HTTP title and a domain code.
// Pass an empty detail to omit it. Never pass an internal error string.
func New(status int, code, detail string) Problem {
	if status < 400 || status > 599 {
		status = http.StatusInternalServerError
	}
	if code == "" {
		code = defaultCode(status)
	}
	return Problem{
		Type: "about:blank", Title: statusTitle(status),
		Status: status, Code: code, Detail: detail,
	}
}

func statusTitle(status int) string {
	if title := http.StatusText(status); title != "" {
		return title
	}
	if status >= 500 {
		return "Server Error"
	}
	return "Client Error"
}

func defaultCode(status int) string {
	switch status {
	case http.StatusBadRequest:
		return "bad_request"
	case http.StatusUnauthorized:
		return "unauthorized"
	case http.StatusForbidden:
		return "forbidden"
	case http.StatusNotFound:
		return "not_found"
	case http.StatusConflict:
		return "conflict"
	case http.StatusPreconditionFailed:
		return "precondition_failed"
	case http.StatusPreconditionRequired:
		return "precondition_required"
	case http.StatusTooManyRequests:
		return "too_many_requests"
	case http.StatusServiceUnavailable:
		return "service_unavailable"
	}
	if status >= 500 {
		return "internal_error"
	}
	return "client_error"
}

var extensionName = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_]*$`)

// Write sends p as application/problem+json. It derives request_id from
// requestid.Middleware and reserves standard members even when omitted.
func Write(w http.ResponseWriter, r *http.Request, p Problem) {
	if p.Status < 400 || p.Status > 599 {
		p = New(http.StatusInternalServerError, "", "")
	}
	if p.Type == "" {
		p.Type = "about:blank"
	}
	if p.Type == "about:blank" || p.Title == "" {
		p.Title = statusTitle(p.Status)
	}
	if p.Code == "" {
		p.Code = defaultCode(p.Status)
	}

	body := map[string]any{"type": p.Type, "title": p.Title, "status": p.Status, "code": p.Code}
	if id := requestid.FromContext(r.Context()); id != "" {
		body["request_id"] = id
	}
	if p.Status < 500 {
		if p.Detail != "" {
			body["detail"] = p.Detail
		}
		if p.Instance != "" {
			body["instance"] = p.Instance
		}
		for name, value := range p.Extensions {
			switch name {
			case "type", "title", "status", "code", "detail", "instance", "request_id":
				continue
			}
			if extensionName.MatchString(name) && jsonValue(value, 0) {
				body[name] = value
			}
		}
	} else {
		body["type"] = "about:blank"
		body["title"] = statusTitle(p.Status)
	}
	w.Header().Set("Content-Type", "application/problem+json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Del("Content-Length")
	w.WriteHeader(p.Status)
	if r.Method != http.MethodHead {
		_ = json.NewEncoder(w).Encode(body)
	}
}

func jsonValue(value any, depth int) bool {
	if depth > 16 {
		return false
	}
	switch v := value.(type) {
	case nil, bool, string, int, int8, int16, int32, int64, uint, uint8, uint16, uint32, uint64:
		return true
	case float32:
		return !math.IsNaN(float64(v)) && !math.IsInf(float64(v), 0)
	case float64:
		return !math.IsNaN(v) && !math.IsInf(v, 0)
	case []any:
		for _, element := range v {
			if !jsonValue(element, depth+1) {
				return false
			}
		}
		return true
	case map[string]any:
		for _, element := range v {
			if !jsonValue(element, depth+1) {
				return false
			}
		}
		return true
	}
	return false
}
