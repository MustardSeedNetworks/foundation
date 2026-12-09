// SPDX-License-Identifier: BUSL-1.1

package redact

import (
	"context"
	"log/slog"
)

// Handler is a [slog.Handler] that redacts every record before passing it to
// the handler it wraps: the message through [String], every attribute under a
// sensitive [Key] replaced, every other value through [Value], in groups too.
// Under a group whose name is a sensitive key (WithGroup("credentials")),
// every attribute is replaced.
type Handler struct {
	inner     slog.Handler
	r         *Redactor
	sensitive bool
}

// NewHandler wraps inner. Put it outside every sink that must not see a
// secret: a product's stream and SSE tees belong inside it.
func NewHandler(inner slog.Handler) *Handler { return std.NewHandler(inner) }

// NewHandler is [NewHandler] with the redactor's extra names.
func (r *Redactor) NewHandler(inner slog.Handler) *Handler {
	return &Handler{inner: inner, r: r}
}

// Enabled reports whether the wrapped handler handles records at level.
func (h *Handler) Enabled(ctx context.Context, level slog.Level) bool {
	return h.inner.Enabled(ctx, level)
}

// Handle redacts r and passes it on.
func (h *Handler) Handle(ctx context.Context, r slog.Record) error {
	out := slog.NewRecord(r.Time, r.Level, h.r.String(r.Message), r.PC)
	r.Attrs(func(a slog.Attr) bool {
		out.AddAttrs(h.attr(a))
		return true
	})
	return h.inner.Handle(ctx, out)
}

// WithAttrs redacts attrs and returns a handler that adds them to every record.
func (h *Handler) WithAttrs(attrs []slog.Attr) slog.Handler {
	redacted := make([]slog.Attr, len(attrs))
	for i, a := range attrs {
		redacted[i] = h.attr(a)
	}
	return &Handler{inner: h.inner.WithAttrs(redacted), r: h.r, sensitive: h.sensitive}
}

// WithGroup returns a handler that nests later attributes under name.
func (h *Handler) WithGroup(name string) slog.Handler {
	return &Handler{inner: h.inner.WithGroup(name), r: h.r, sensitive: h.sensitive || h.r.Key(name)}
}

func (h *Handler) attr(a slog.Attr) slog.Attr {
	if h.sensitive {
		return slog.String(a.Key, Placeholder)
	}
	return h.r.Attr(a)
}

// Attr returns a with its value redacted. A [slog.LogValuer] is resolved
// first, so a value that renders itself lazily is redacted too. Under a
// sensitive key only a bool, duration or time is kept, since none can hold a
// secret (tokenPresent=true); a number can be a PIN.
func Attr(a slog.Attr) slog.Attr { return std.Attr(a) }

// Attr is [Attr] with the redactor's extra names.
func (r *Redactor) Attr(a slog.Attr) slog.Attr {
	v := a.Value.Resolve()
	if k := v.Kind(); k == slog.KindBool || k == slog.KindDuration || k == slog.KindTime {
		return slog.Attr{Key: a.Key, Value: v}
	}
	if r.Key(a.Key) {
		return slog.String(a.Key, Placeholder)
	}
	switch v.Kind() {
	case slog.KindString:
		return slog.String(a.Key, r.String(v.String()))
	case slog.KindGroup:
		group := v.Group()
		redacted := make([]slog.Attr, len(group))
		for i, nested := range group {
			redacted[i] = r.Attr(nested)
		}
		return slog.Attr{Key: a.Key, Value: slog.GroupValue(redacted...)}
	case slog.KindAny, slog.KindLogValuer:
		return slog.Any(a.Key, r.Value(v.Any()))
	default:
		return slog.Attr{Key: a.Key, Value: v}
	}
}
