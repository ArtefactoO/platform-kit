// Package logging provides JSON logging and HTTP access logs.
package logging

import (
	"context"
	"errors"
	"log/slog"
	"math"
	"os"
	"reflect"
	"strings"
	"unicode"

	"github.com/ArtefactoO/platform-kit/requestid"
)

// New writes JSON logs to stdout at LOG_LEVEL (INFO by default). Keep
// credentials and raw errors out of messages; field redaction is key-based.
func New(component string) (*slog.Logger, error) {
	level := slog.LevelInfo
	if value := strings.TrimSpace(os.Getenv("LOG_LEVEL")); value != "" {
		if err := level.UnmarshalText([]byte(value)); err != nil {
			return nil, errors.New("logging: invalid LOG_LEVEL")
		}
	}
	return newLogger(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: level}), component), nil
}

const requestIDKey = "request_id"

func newLogger(handler slog.Handler, component string) *slog.Logger {
	return slog.New(redactingHandler{Handler: handler}).With("component", component)
}

type redactingHandler struct {
	slog.Handler
	masked bool
}

func (h redactingHandler) Handle(ctx context.Context, record slog.Record) error {
	clean := slog.NewRecord(record.Time, record.Level, record.Message, record.PC)
	if !h.masked {
		record.Attrs(func(attr slog.Attr) bool {
			if attr.Key != requestIDKey {
				clean.AddAttrs(safeAttr(attr, 0))
			}
			return true
		})
	}
	if id := requestid.FromContext(ctx); id != "" {
		clean.AddAttrs(slog.String(requestIDKey, id))
	}
	return h.Handler.Handle(ctx, clean)
}

func (h redactingHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	if h.masked {
		return h
	}
	clean := make([]slog.Attr, 0, len(attrs))
	for _, attr := range attrs {
		if attr.Key != requestIDKey {
			clean = append(clean, safeAttr(attr, 0))
		}
	}
	return redactingHandler{Handler: h.Handler.WithAttrs(clean)}
}

func (h redactingHandler) WithGroup(name string) slog.Handler {
	if h.masked {
		return h
	}
	if sensitive(name) || errorKey(name) {
		attr := safeAttr(slog.String(name, ""), 0)
		return redactingHandler{Handler: h.Handler.WithAttrs([]slog.Attr{attr}), masked: true}
	}
	return redactingHandler{Handler: h.Handler.WithGroup(name)}
}

func sensitive(key string) bool {
	key = strings.Map(func(r rune) rune {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			return unicode.ToLower(r)
		}
		return -1
	}, key)
	for _, fragment := range []string{
		"authorization", "cookie", "token", "password", "passwd", "secret",
		"apikey", "accesskey", "privatekey", "credential", "sessionid", "csrf",
	} {
		if strings.Contains(key, fragment) {
			return true
		}
	}
	switch key {
	case "auth", "bearer", "session", "passphrase", "codeverifier", "verifier", "nonce",
		"dsn", "connectionstring", "databaseurl", "keypem":
		return true
	}
	return false
}

func safeAttrs(attrs []slog.Attr, depth int) []slog.Attr {
	result := make([]slog.Attr, len(attrs))
	for i, attr := range attrs {
		result[i] = safeAttr(attr, depth)
	}
	return result
}

func safeAttr(attr slog.Attr, depth int) slog.Attr {
	switch {
	case errorKey(attr.Key):
		return slog.String(attr.Key, "[ERROR]")
	case sensitive(attr.Key):
		return slog.String(attr.Key, "[REDACTED]")
	case depth >= 16:
		return slog.String(attr.Key, "[OMITTED]")
	}
	if _, ok := attr.Value.Any().(error); ok {
		return slog.String(attr.Key, "[ERROR]")
	}
	value := attr.Value.Resolve()
	switch value.Kind() {
	case slog.KindGroup:
		return slog.Attr{Key: attr.Key, Value: slog.GroupValue(safeAttrs(value.Group(), depth+1)...)}
	case slog.KindAny:
		return slog.Any(attr.Key, safeValue(reflect.ValueOf(value.Any()), depth))
	default:
		return slog.Attr{Key: attr.Key, Value: value}
	}
}

// Inspect data without invoking MarshalJSON, Error, or String methods.
func safeValue(value reflect.Value, depth int) any {
	if depth >= 16 {
		return "[OMITTED]"
	}
	if !value.IsValid() {
		return nil
	}
	if _, ok := value.Interface().(error); ok {
		return "[ERROR]"
	}
	switch value.Kind() {
	case reflect.Pointer, reflect.Interface:
		if value.IsNil() {
			return nil
		}
		return safeValue(value.Elem(), depth+1)
	case reflect.Map:
		if value.Type().Key().Kind() != reflect.String {
			return "[OMITTED]"
		}
		fields := make(map[string]any, value.Len())
		for entry := value.MapRange(); entry.Next(); {
			key := entry.Key().String()
			fields[key] = safeField(key, entry.Value(), depth+1)
		}
		return fields
	case reflect.Struct:
		fields := make(map[string]any)
		for i := range value.NumField() {
			field := value.Type().Field(i)
			if !field.IsExported() {
				continue
			}
			key, _, _ := strings.Cut(field.Tag.Get("json"), ",")
			if key == "-" {
				continue
			}
			if key == "" {
				key = field.Name
			}
			switch {
			case sensitive(field.Name):
				fields[key] = "[REDACTED]"
			case errorKey(field.Name):
				fields[key] = "[ERROR]"
			default:
				fields[key] = safeField(key, value.Field(i), depth+1)
			}
		}
		return fields
	case reflect.Slice, reflect.Array:
		if value.Type().Elem().Kind() == reflect.Uint8 {
			return "[OMITTED]"
		}
		items := make([]any, value.Len())
		for i := range items {
			items[i] = safeValue(value.Index(i), depth+1)
		}
		return items
	case reflect.String:
		return value.String()
	case reflect.Bool:
		return value.Bool()
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		return value.Int()
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		return value.Uint()
	case reflect.Float32, reflect.Float64:
		number := value.Float()
		if math.IsNaN(number) || math.IsInf(number, 0) {
			return "[OMITTED]"
		}
		return number
	default:
		return "[OMITTED]"
	}
}

func errorKey(key string) bool {
	return strings.EqualFold(key, "error") || strings.EqualFold(key, "err")
}

func safeField(key string, value reflect.Value, depth int) any {
	if errorKey(key) {
		return "[ERROR]"
	}
	if sensitive(key) {
		return "[REDACTED]"
	}
	return safeValue(value, depth)
}
