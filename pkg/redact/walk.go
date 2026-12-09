// SPDX-License-Identifier: BUSL-1.1

package redact

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"reflect"
)

// maxDepth bounds how far [Value] descends into nested maps and slices. A
// value nested deeper is replaced whole, so a cycle or a hostile structure
// cannot run the walk away and nothing past the bound is logged unread.
const maxDepth = 16

// Map returns a copy of m with the value of every sensitive [Key] replaced by
// [Placeholder] and every other value redacted by [Value], however deeply it
// is nested.
func Map(m map[string]any) map[string]any { return std.Map(m) }

// Map is [Map] with the redactor's extra names.
func (r *Redactor) Map(m map[string]any) map[string]any {
	return r.walkMap(m, 0)
}

// Value returns v as it may be logged:
//
//   - a string, byte slice or array, error or [fmt.Stringer] is rendered and
//     passed through [String] (a named string or byte type too), and
//     json.RawMessage is decoded and walked;
//   - a *url.URL loses its password;
//   - headers, url.Values and maps are copied with every sensitive key's value
//     replaced, and slices element by element, all recursively;
//   - a bool or number, or a slice or array of numbers or bools, is kept;
//   - anything else (a struct) is rendered through encoding/json and walked
//     like a map, so a field that names a secret is replaced. A value that
//     cannot be rendered is replaced whole.
//
// A value whose Error, String or MarshalJSON panics is replaced whole, so a
// log call never takes the process down.
func Value(v any) any { return std.Value(v) }

// Value is [Value] with the redactor's extra names.
func (r *Redactor) Value(v any) (out any) {
	defer func() {
		if recover() != nil {
			out = Placeholder
		}
	}()
	return r.walk(v, 0)
}

func (r *Redactor) walk(v any, depth int) any {
	if depth > maxDepth {
		return Placeholder
	}
	if rv := reflect.ValueOf(v); v == nil || (rv.Kind() == reflect.Pointer && rv.IsNil()) {
		return nil
	}
	switch t := v.(type) {
	case json.Number:
		if r.String(string(t)) != string(t) {
			return Placeholder
		}
		return t
	case string:
		return r.String(t)
	case json.RawMessage:
		var decoded any
		if err := json.Unmarshal(t, &decoded); err != nil {
			return r.String(string(t))
		}
		return r.walk(decoded, depth+1)
	case *url.URL:
		return r.String(t.Redacted())
	case error:
		return r.String(t.Error())
	case http.Header:
		return r.Headers(t)
	case url.Values:
		return r.walkMultiMap(t, depth)
	case map[string][]string:
		return r.walkMultiMap(t, depth)
	case map[string]any:
		return r.walkMap(t, depth)
	case map[string]string:
		out := make(map[string]any, len(t))
		for k, s := range t {
			out[k] = s
		}
		return r.walkMap(out, depth)
	case []any:
		out := make([]any, len(t))
		for i, e := range t {
			out[i] = r.walk(e, depth+1)
		}
		return out
	case []string:
		out := make([]string, len(t))
		for i, e := range t {
			out[i] = r.String(e)
		}
		return out
	}
	rv := reflect.ValueOf(v)
	switch {
	case rv.Kind() == reflect.String:
		return r.String(rv.String())
	case isList(rv) && rv.Type().Elem().Kind() == reflect.Uint8:
		if rv.Kind() == reflect.Array {
			addressable := reflect.New(rv.Type()).Elem()
			addressable.Set(rv)
			rv = addressable.Slice(0, addressable.Len())
		}
		return r.String(string(rv.Bytes()))
	case scalarKind(rv.Kind()), isList(rv) && scalarKind(rv.Type().Elem().Kind()):
		return v
	}
	if s, ok := v.(fmt.Stringer); ok {
		return r.String(s.String())
	}
	return r.walkRendered(v, depth)
}

// walkRendered renders v as JSON and walks the result, which turns a struct's
// fields into a map whose keys [Key] can judge.
func (r *Redactor) walkRendered(v any, depth int) any {
	encoded, err := json.Marshal(v)
	if err != nil {
		return Placeholder
	}
	decoder := json.NewDecoder(bytes.NewReader(encoded))
	decoder.UseNumber()
	var decoded any
	if err := decoder.Decode(&decoded); err != nil {
		return Placeholder
	}
	return r.walk(decoded, depth+1)
}

func (r *Redactor) walkMap(m map[string]any, depth int) map[string]any {
	out := make(map[string]any, len(m))
	for k, v := range m {
		if r.valueKey(k) {
			out[k] = Placeholder
			continue
		}
		out[k] = r.walk(v, depth+1)
	}
	return out
}

func (r *Redactor) walkMultiMap(m map[string][]string, depth int) map[string]any {
	out := make(map[string]any, len(m))
	for k, values := range m {
		if r.valueKey(k) {
			out[k] = Placeholder
			continue
		}
		out[k] = r.walk(values, depth+1)
	}
	return out
}

func isList(rv reflect.Value) bool {
	return rv.Kind() == reflect.Slice || rv.Kind() == reflect.Array
}

func scalarKind(k reflect.Kind) bool {
	switch k {
	case reflect.Bool, reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64,
		reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64, reflect.Uintptr,
		reflect.Float32, reflect.Float64, reflect.Complex64, reflect.Complex128:
		return true
	default:
		return false
	}
}
