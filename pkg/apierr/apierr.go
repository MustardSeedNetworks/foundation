// SPDX-License-Identifier: BUSL-1.1

// Package apierr is the fleet's one error shape for a failed action. Every
// failure an operator sees, in a UI or a CLI, says what happened and why
// (Message), what to do next (Hint, with the exact command when there is one),
// and carries the request ID that ties it to the daemon log line holding the
// underlying cause. A generic message, a toast that vanishes or a cause that
// is never logged is a defect (owner rule, 2026-11-30; see ADR-0006).
//
// The code set is closed. Each [Code] maps to exactly one HTTP status and one
// Connect code, and only [Internal] is a 500: input the operator can fix is a
// 4xx, and a peer or subsystem outside the daemon is a 502 or 503.
package apierr

import (
	"errors"
	"net/http"
	"time"
)

// Code is the machine-readable class of a failure. The set is closed: a client
// may switch on it, and adding a member is a fleet-wide change (ADR-0006).
type Code string

// The closed set. The interface_*, config_invalid, session_conflict and
// address_conflict members are niac's simulation-start vocabulary, kept
// verbatim so niac's typed errors and this package agree on the wire.
const (
	InvalidInput         Code = "invalid_input"
	ConfigInvalid        Code = "config_invalid"
	Unauthenticated      Code = "unauthenticated"
	PermissionDenied     Code = "permission_denied"
	InterfaceNotApproved Code = "interface_not_approved"
	NotFound             Code = "not_found"
	InterfaceNotFound    Code = "interface_not_found"
	Conflict             Code = "conflict"
	SessionConflict      Code = "session_conflict"
	AddressConflict      Code = "address_conflict"
	Precondition         Code = "precondition"
	InterfaceDown        Code = "interface_down"
	RateLimited          Code = "rate_limited"
	Internal             Code = "internal"
	Unreachable          Code = "unreachable"
	Unavailable          Code = "unavailable"
)

// Connect codes by number (connectrpc.com/connect's Code values, which are the
// gRPC canonical codes). Kept as numbers so foundation does not depend on
// Connect; trellis converts with connect.Code(n).
const (
	connectInvalidArgument    uint32 = 3
	connectNotFound           uint32 = 5
	connectAlreadyExists      uint32 = 6
	connectPermissionDenied   uint32 = 7
	connectResourceExhausted  uint32 = 8
	connectFailedPrecondition uint32 = 9
	connectInternal           uint32 = 13
	connectUnavailable        uint32 = 14
	connectUnauthenticated    uint32 = 16
)

type mapping struct {
	status  int
	connect uint32
}

var mappings = map[Code]mapping{
	InvalidInput:         {http.StatusBadRequest, connectInvalidArgument},
	ConfigInvalid:        {http.StatusBadRequest, connectInvalidArgument},
	Unauthenticated:      {http.StatusUnauthorized, connectUnauthenticated},
	PermissionDenied:     {http.StatusForbidden, connectPermissionDenied},
	InterfaceNotApproved: {http.StatusForbidden, connectPermissionDenied},
	NotFound:             {http.StatusNotFound, connectNotFound},
	InterfaceNotFound:    {http.StatusNotFound, connectNotFound},
	Conflict:             {http.StatusConflict, connectAlreadyExists},
	SessionConflict:      {http.StatusConflict, connectAlreadyExists},
	AddressConflict:      {http.StatusConflict, connectAlreadyExists},
	Precondition:         {http.StatusUnprocessableEntity, connectFailedPrecondition},
	InterfaceDown:        {http.StatusUnprocessableEntity, connectFailedPrecondition},
	RateLimited:          {http.StatusTooManyRequests, connectResourceExhausted},
	Internal:             {http.StatusInternalServerError, connectInternal},
	Unreachable:          {http.StatusBadGateway, connectUnavailable},
	Unavailable:          {http.StatusServiceUnavailable, connectUnavailable},
}

// Valid reports whether c is a member of the closed set.
func (c Code) Valid() bool {
	_, ok := mappings[c]
	return ok
}

// HTTPStatus is the status a response with this code carries. A code outside
// the set is treated as [Internal]: it is a programming error, and the client
// must not be told it was at fault.
func (c Code) HTTPStatus() int {
	if m, ok := mappings[c]; ok {
		return m.status
	}
	return http.StatusInternalServerError
}

// ConnectCode is the Connect (gRPC canonical) code number for c, for
// connect.Code(n). A code outside the set maps to internal.
func (c Code) ConnectCode() uint32 {
	if m, ok := mappings[c]; ok {
		return m.connect
	}
	return connectInternal
}

// Error is a failure an operator can act on. Message and Hint are shown to
// the operator; the cause is logged at the write site and never sent.
type Error struct {
	Code Code
	// Message says what happened and why, in the operator's terms.
	Message string
	// Hint is the next step, with the exact command in backticks when one
	// exists. Empty only when there is genuinely nothing the operator can do.
	Hint string
	// Field names the input at fault (a form key) for an input-class code.
	Field string
	// RetryAfter is how long a client should wait before retrying, for
	// [RateLimited] and [Unavailable]. Zero means no advice.
	RetryAfter time.Duration

	cause error
}

// New returns an Error with no underlying cause.
func New(code Code, message, hint string) *Error {
	return &Error{Code: code, Message: message, Hint: hint}
}

// Wrap returns an Error whose underlying cause is logged when it is written.
func Wrap(cause error, code Code, message, hint string) *Error {
	return &Error{Code: code, Message: message, Hint: hint, cause: cause}
}

// Invalid is an [InvalidInput] error on one field.
func Invalid(field, message, hint string) *Error {
	return &Error{Code: InvalidInput, Message: message, Hint: hint, Field: field}
}

// WithField returns a copy of e naming the input field at fault.
func (e *Error) WithField(field string) *Error {
	c := *e
	c.Field = field
	return &c
}

// WithRetryAfter returns a copy of e advising the client when to retry.
func (e *Error) WithRetryAfter(d time.Duration) *Error {
	c := *e
	c.RetryAfter = d
	return &c
}

// WithCause returns a copy of e carrying cause for the log.
func (e *Error) WithCause(cause error) *Error {
	c := *e
	c.cause = cause
	return &c
}

// Error renders the operator-facing text, suitable for a CLI: the message,
// then the next step on its own line.
func (e *Error) Error() string {
	if e.Hint == "" {
		return e.Message
	}
	return e.Message + "\nNext step: " + e.Hint
}

// Unwrap exposes the underlying cause to errors.Is and errors.As.
func (e *Error) Unwrap() error { return e.cause }

// Cause is the underlying error, or nil.
func (e *Error) Cause() error { return e.cause }

// As returns the first *Error in err's chain.
func As(err error) (*Error, bool) {
	var e *Error
	ok := errors.As(err, &e)
	return e, ok
}
