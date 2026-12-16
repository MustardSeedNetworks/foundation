// SPDX-License-Identifier: BUSL-1.1

package apierr

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
)

// errTrailingData is the cause behind a body with more after its JSON value.
var errTrailingData = errors.New("trailing data after the JSON value")

// unknownFieldPrefix is how encoding/json words a field DisallowUnknownFields
// refused. It is not an exported error type, so a test pins the wording.
const unknownFieldPrefix = "json: unknown field "

// DecodeJSON reads exactly one JSON value from r's body into dst, strictly: at
// most limit bytes, no field dst does not declare, nothing after the value.
// Typo'd and renamed fields fail loudly instead of being dropped, and a second
// value smuggled after the first is refused.
//
// It returns nil or an [*Error] of code [InvalidInput] for the caller to
// write; it writes nothing itself, so a product keeps its own writer (and,
// for seed, its localized text). The parser's own text stays in the cause,
// for the log: it can quote the body back.
func DecodeJSON(w http.ResponseWriter, r *http.Request, dst any, limit int64) error {
	r.Body = http.MaxBytesReader(w, r.Body, limit)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()

	if err := dec.Decode(dst); err != nil {
		return decodeFailure(err)
	}
	if dec.More() {
		return Wrap(errTrailingData, InvalidInput,
			"The request body has data after its JSON object.",
			"Send exactly one JSON object.").WithField("body")
	}
	return nil
}

func decodeFailure(err error) *Error {
	if tooBig, ok := errors.AsType[*http.MaxBytesError](err); ok {
		return Wrap(err, InvalidInput,
			fmt.Sprintf("The request body is larger than the %s this endpoint accepts.", byteSize(tooBig.Limit)),
			"Send a smaller body; split a large import into parts.").WithField("body")
	}
	if field, ok := strings.CutPrefix(err.Error(), unknownFieldPrefix); ok {
		field = strings.Trim(field, `"`)
		return Wrap(err, InvalidInput,
			"The request has a field this endpoint does not accept: "+field+".",
			"Remove it; the API reference lists the fields each endpoint takes.").WithField(field)
	}
	return Wrap(err, InvalidInput,
		"The request body is not valid JSON for this endpoint.",
		"Send one JSON object with only the fields this endpoint documents.").WithField("body")
}

// byteSize words a body limit the way an operator reads one.
func byteSize(n int64) string {
	const kib, mib = 1 << 10, 1 << 20
	switch {
	case n >= mib && n%mib == 0:
		return fmt.Sprintf("%d MiB", n/mib)
	case n >= kib && n%kib == 0:
		return fmt.Sprintf("%d KiB", n/kib)
	}
	return fmt.Sprintf("%d bytes", n)
}
