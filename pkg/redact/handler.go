// SPDX-License-Identifier: BUSL-1.1

package redact

import (
	"context"
	"log/slog"
	"net/http"
)

// Handler is a [slog.Handler] that redacts every record before passing it to
// the handler it wraps: the message through [String], every attribute under a
// sensitive [Key] replaced, and every string, error, header and map value
// redacted, in groups too.
type Handler struct {
	inner slog.Handler
}

// NewHandler wraps inner. Put it outside every sink that must not see a
// secret: a product's stream and SSE tees belong inside it.
func NewHandler(inner slog.Handler) *Handler {
	return &Handler{inner: inner}
}

// Enabled reports whether the wrapped handler handles records at level.
func (h *Handler) Enabled(ctx context.Context, level slog.Level) bool {
	return h.inner.Enabled(ctx, level)
}

// Handle redacts r and passes it on.
func (h *Handler) Handle(ctx context.Context, r slog.Record) error {
	out := slog.NewRecord(r.Time, r.Level, String(r.Message), r.PC)
	r.Attrs(func(a slog.Attr) bool {
		out.AddAttrs(Attr(a))
		return true
	})
	return h.inner.Handle(ctx, out)
}

// WithAttrs redacts attrs and returns a handler that adds them to every record.
func (h *Handler) WithAttrs(attrs []slog.Attr) slog.Handler {
	redacted := make([]slog.Attr, len(attrs))
	for i, a := range attrs {
		redacted[i] = Attr(a)
	}
	return &Handler{inner: h.inner.WithAttrs(redacted)}
}

// WithGroup returns a handler that nests later attributes under name.
func (h *Handler) WithGroup(name string) slog.Handler {
	return &Handler{inner: h.inner.WithGroup(name)}
}

// Attr returns a with its value redacted. A [slog.LogValuer] is resolved
// first, so a value that renders itself lazily is redacted too. A number,
// bool, duration or time under a sensitive key is kept: tokenCount=3 holds no
// secret.
func Attr(a slog.Attr) slog.Attr {
	v := a.Value.Resolve()
	if scalar(v.Kind()) {
		return slog.Attr{Key: a.Key, Value: v}
	}
	if Key(a.Key) {
		return slog.String(a.Key, Placeholder)
	}
	if v.Kind() == slog.KindString {
		return slog.String(a.Key, String(v.String()))
	}
	if v.Kind() == slog.KindGroup {
		group := v.Group()
		redacted := make([]slog.Attr, len(group))
		for i, nested := range group {
			redacted[i] = Attr(nested)
		}
		return slog.Attr{Key: a.Key, Value: slog.GroupValue(redacted...)}
	}
	switch value := v.Any().(type) {
	case error:
		return slog.String(a.Key, String(value.Error()))
	case http.Header:
		return slog.Any(a.Key, Headers(value))
	case map[string]any:
		return slog.Any(a.Key, Map(value))
	case map[string]string:
		m := make(map[string]any, len(value))
		for k, s := range value {
			m[k] = s
		}
		return slog.Any(a.Key, Map(m))
	}
	return slog.Attr{Key: a.Key, Value: v}
}

func scalar(k slog.Kind) bool {
	return k == slog.KindInt64 || k == slog.KindUint64 || k == slog.KindFloat64 ||
		k == slog.KindBool || k == slog.KindDuration || k == slog.KindTime
}
