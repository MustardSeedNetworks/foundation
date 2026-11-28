// SPDX-License-Identifier: BUSL-1.1

// Package authlog emits the fleet-wide event=auth.forbidden record, so one
// SIEM rule matches a denial in any product. Which requests are denied, and
// for which reason, is the product's decision; this package fixes the event
// name, the reason vocabulary and the attribute keys.
package authlog

import (
	"context"
	"log/slog"
	"net/http"
	"strings"
	"unicode"
)

// Reason says why a request was denied. The vocabulary is closed on purpose:
// a product that needs another reason adds it here so every product shares it.
type Reason string

const (
	// ReasonCredentials: no valid credentials, such as a failed login or a
	// missing, malformed, expired or revoked token.
	ReasonCredentials Reason = "credentials"
	// ReasonRole: the caller is authenticated but its role is too low.
	ReasonRole Reason = "role"
	// ReasonScope: the caller's token scope is too narrow for the request.
	ReasonScope Reason = "scope"
	// ReasonLocked: a password login refused because repeated failures locked
	// the account. The client is told what it is told for a wrong password;
	// only the audit trail tells the two apart.
	ReasonLocked Reason = "locked"
	// ReasonHost: the Host header names a host the daemon does not serve.
	ReasonHost Reason = "host"
)

// Forbidden logs one denied request at warn level. clientIP is the caller's
// address as the product resolves it (proxy trust is the product's policy).
// username is optional and omitted from the record when empty.
func Forbidden(ctx context.Context, logger *slog.Logger, r *http.Request, reason Reason, clientIP, username string) {
	attrs := []slog.Attr{
		slog.String("event", "auth.forbidden"),
		slog.String("reason", string(reason)),
		slog.String("client_ip", clean(clientIP)),
		slog.String("path", clean(r.URL.Path)),
		slog.String("method", clean(r.Method)),
	}
	if username != "" {
		attrs = append(attrs, slog.String("username", clean(username)))
	}
	logger.LogAttrs(ctx, slog.LevelWarn, "Forbidden: request denied", attrs...)
}

// clean removes line breaks and other control characters from a value the
// caller controls, so it cannot forge or split a record in a text sink. A JSON
// handler escapes them anyway; the log is not always JSON.
func clean(s string) string {
	s = strings.ReplaceAll(s, "\n", "")
	s = strings.ReplaceAll(s, "\r", "")
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, s)
}
