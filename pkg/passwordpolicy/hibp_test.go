// SPDX-License-Identifier: BUSL-1.1

package passwordpolicy_test

import (
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/MustardSeedNetworks/foundation/pkg/passwordpolicy"
)

// A passphrase that clears length and strength, so only the breach lookup
// decides the outcome.
const strongCandidate = "cobalt-harbor-lantern-97-quietly"

// candidateSHA1 is strongCandidate's SHA-1, computed outside Go so the test
// checks the hashing rather than repeating it.
const candidateSHA1 = "AFC8CD4DABD1599A30D0D6DEC2C5EF189D160E7C"

func checker(url string) passwordpolicy.HIBP {
	return passwordpolicy.HIBP{Endpoint: url + "/range/", UserAgent: "product/test", Client: &http.Client{Timeout: 2 * time.Second}}
}

func TestHIBPCount(t *testing.T) {
	digest := candidateSHA1
	prefix, suffix := digest[:5], digest[5:]

	for _, tc := range []struct {
		name      string
		handler   http.HandlerFunc
		wantCount int
		wantErr   bool
	}{
		{
			name: "found",
			handler: func(w http.ResponseWriter, _ *http.Request) {
				_, _ = fmt.Fprintf(w, "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF:3\r\n%s:42\r\n", suffix)
			},
			wantCount: 42,
		},
		{
			name: "found, lower case",
			handler: func(w http.ResponseWriter, _ *http.Request) {
				_, _ = fmt.Fprintf(w, "%s:7", strings.ToLower(suffix))
			},
			wantCount: 7,
		},
		{
			name: "padding entry is not a hit",
			handler: func(w http.ResponseWriter, _ *http.Request) {
				_, _ = fmt.Fprintf(w, "%s:0\r\n", suffix)
			},
		},
		{
			name: "not found",
			handler: func(w http.ResponseWriter, _ *http.Request) {
				_, _ = fmt.Fprint(w, "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA:1\r\n\r\nnot-a-line\r\n")
			},
		},
		{
			name:    "server error",
			handler: func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusServiceUnavailable) },
			wantErr: true,
		},
		{
			name: "bad count",
			handler: func(w http.ResponseWriter, _ *http.Request) {
				_, _ = fmt.Fprintf(w, "%s:many\r\n", suffix)
			},
			wantErr: true,
		},
		{
			name: "oversized answer",
			handler: func(w http.ResponseWriter, _ *http.Request) {
				_, _ = w.Write([]byte(strings.Repeat("A", 2<<20+1)))
			},
			wantErr: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/range/"+prefix {
					t.Errorf("path %q sends more than the 5-character prefix", r.URL.Path)
				}
				if r.Header.Get("User-Agent") != "product/test" || r.Header.Get("Add-Padding") != "true" {
					t.Errorf("headers %v", r.Header)
				}
				tc.handler(w, r)
			}))
			defer srv.Close()

			count, err := checker(srv.URL).Count(t.Context(), strongCandidate)
			if tc.wantErr {
				if !errors.Is(err, passwordpolicy.ErrBreachUnavailable) {
					t.Fatalf("err = %v, want ErrBreachUnavailable", err)
				}
				return
			}
			if err != nil || count != tc.wantCount {
				t.Fatalf("Count = %d, %v; want %d", count, err, tc.wantCount)
			}
		})
	}
}

func TestHIBPUnreachable(t *testing.T) {
	srv := httptest.NewServer(http.NotFoundHandler())
	url := srv.URL
	srv.Close()
	if _, err := checker(url).Count(t.Context(), strongCandidate); !errors.Is(err, passwordpolicy.ErrBreachUnavailable) {
		t.Fatalf("err = %v, want ErrBreachUnavailable", err)
	}
	bad := passwordpolicy.HIBP{Endpoint: "://bad", Client: http.DefaultClient}
	if _, err := bad.Count(t.Context(), strongCandidate); !errors.Is(err, passwordpolicy.ErrBreachUnavailable) {
		t.Fatalf("bad endpoint: err = %v", err)
	}
}

func TestNewHIBP(t *testing.T) {
	h := passwordpolicy.NewHIBP("product/1.0")
	if h.Endpoint != passwordpolicy.HIBPEndpoint || h.UserAgent != "product/1.0" || h.Client == nil || h.Client.Timeout == 0 {
		t.Errorf("NewHIBP = %+v", h)
	}
}

// TestCheckWithHIBP runs the checker through Check: a hit rejects, an outage
// does not.
func TestCheckWithHIBP(t *testing.T) {
	suffix := candidateSHA1[5:]
	hit := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = fmt.Fprintf(w, "%s:9\r\n", suffix)
	}))
	defer hit.Close()
	down := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusBadGateway)
	}))
	defer down.Close()

	_, err := passwordpolicy.Check(t.Context(), strongCandidate, passwordpolicy.Context{Breach: checker(hit.URL)})
	var rej *passwordpolicy.Rejection
	if !errors.Is(err, passwordpolicy.ErrBreached) || !errors.As(err, &rej) || rej.BreachCount != 9 {
		t.Fatalf("breached password: err = %v", err)
	}

	res, err := passwordpolicy.Check(t.Context(), strongCandidate, passwordpolicy.Context{Breach: checker(down.URL)})
	if err != nil || res.BreachChecked || !errors.Is(res.BreachErr, passwordpolicy.ErrBreachUnavailable) {
		t.Fatalf("outage: res = %+v, err = %v", res, err)
	}
}
