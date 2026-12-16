// SPDX-License-Identifier: BUSL-1.1

package apierr_test

import (
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/MustardSeedNetworks/foundation/pkg/apierr"
	"github.com/MustardSeedNetworks/foundation/pkg/httpserver/route"
)

type decodeTarget struct {
	Name  string `json:"name"`
	Count int    `json:"count"`
}

func TestDecodeJSON(t *testing.T) {
	for _, tc := range []struct {
		name      string
		body      string
		limit     int64
		wantErr   bool
		wantField string
		wantMsg   string
	}{
		{name: "valid", body: `{"name":"a","count":2}`, limit: 1024},
		{name: "valid with trailing whitespace", body: "{\"name\":\"a\"}\n\t ", limit: 1024},
		{name: "unknown field", body: `{"name":"a","nmae":"b"}`, limit: 1024, wantErr: true, wantField: "nmae", wantMsg: "does not accept: nmae."},
		{name: "trailing value", body: `{"name":"a"}{"name":"b"}`, limit: 1024, wantErr: true, wantField: "body", wantMsg: "data after its JSON object"},
		{name: "trailing garbage", body: `{"name":"a"} x`, limit: 1024, wantErr: true, wantField: "body", wantMsg: "data after its JSON object"},
		{name: "malformed", body: `{"name":`, limit: 1024, wantErr: true, wantField: "body", wantMsg: "not valid JSON"},
		{name: "wrong type", body: `{"count":"two"}`, limit: 1024, wantErr: true, wantField: "body", wantMsg: "not valid JSON"},
		{name: "empty", body: ``, limit: 1024, wantErr: true, wantField: "body", wantMsg: "not valid JSON"},
		{name: "too large KiB", body: `{"name":"` + strings.Repeat("a", 2048) + `"}`, limit: 1024, wantErr: true, wantField: "body", wantMsg: "larger than the 1 KiB"},
		{name: "too large MiB", body: `{"name":"` + strings.Repeat("a", 1<<20) + `"}`, limit: 1 << 20, wantErr: true, wantField: "body", wantMsg: "larger than the 1 MiB"},
		{name: "too large bytes", body: `{"name":"abcdefgh"}`, limit: 10, wantErr: true, wantField: "body", wantMsg: "larger than the 10 bytes"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/", strings.NewReader(tc.body))
			var dst decodeTarget
			err := apierr.DecodeJSON(httptest.NewRecorder(), r, &dst, tc.limit)
			if !tc.wantErr {
				if err != nil {
					t.Fatalf("DecodeJSON: %v", err)
				}
				if dst.Name != "a" {
					t.Errorf("decoded %+v", dst)
				}
				return
			}
			e, ok := apierr.As(err)
			if !ok {
				t.Fatalf("error %v is not an *apierr.Error", err)
			}
			if e.Code != apierr.InvalidInput || e.Field != tc.wantField || !strings.Contains(e.Message, tc.wantMsg) || e.Hint == "" {
				t.Errorf("got code %q field %q message %q hint %q", e.Code, e.Field, e.Message, e.Hint)
			}
			if e.Cause() == nil {
				t.Error("the parser's error was not kept as the cause")
			}
		})
	}
}

// TestUnknownFieldWording pins encoding/json's wording for a refused field:
// DecodeJSON reads the field name out of it, and a Go release that rewords it
// would otherwise silently turn every unknown-field answer generic.
func TestUnknownFieldWording(t *testing.T) {
	dec := json.NewDecoder(strings.NewReader(`{"nope":1}`))
	dec.DisallowUnknownFields()
	err := dec.Decode(&decodeTarget{})
	if err == nil || err.Error() != `json: unknown field "nope"` {
		t.Fatalf("encoding/json now words an unknown field as %v", err)
	}
}

func TestDecodeJSONWritesNothing(t *testing.T) {
	w := httptest.NewRecorder()
	r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/", strings.NewReader(`nope`))
	if err := apierr.DecodeJSON(w, r, &decodeTarget{}, 64); err == nil {
		t.Fatal("malformed body decoded")
	}
	if w.Body.Len() != 0 || len(w.Header()) != 0 {
		t.Error("DecodeJSON wrote to the response; the caller owns the writer")
	}
}

func TestCORSRefusalHint(t *testing.T) {
	w := httptest.NewRecorder()
	r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/", nil)
	apierr.ErrorFunc(slog.New(slog.DiscardHandler))(w, r, http.StatusForbidden, route.CodeCORSRefused, "Requests from this page's origin are not allowed.")
	var b apierr.Body
	if err := json.NewDecoder(w.Body).Decode(&b); err != nil {
		t.Fatal(err)
	}
	if w.Code != http.StatusForbidden || b.Code != apierr.PermissionDenied || !strings.Contains(b.Hint, "daemon's own address") {
		t.Errorf("got %d %+v", w.Code, b)
	}
}
