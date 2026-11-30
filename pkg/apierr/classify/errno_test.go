// SPDX-License-Identifier: BUSL-1.1

package classify_test

import (
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/MustardSeedNetworks/foundation/pkg/apierr"
	"github.com/MustardSeedNetworks/foundation/pkg/apierr/classify"
)

// Real failures produced by this OS, so each platform's errno table is
// exercised on its own CI runner rather than by string matching.
func TestCauseRealErrors(t *testing.T) {
	t.Run("missing file", func(t *testing.T) {
		_, err := os.Open(filepath.Join(t.TempDir(), "absent.crt"))
		got := classify.Cause(err)
		if got == nil || got.Code != apierr.NotFound {
			t.Fatalf("got %+v", got)
		}
	})

	t.Run("port already bound", func(t *testing.T) {
		ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = ln.Close() }()
		lc := net.ListenConfig{}
		_, err = lc.Listen(t.Context(), "tcp", ln.Addr().String())
		if err == nil {
			t.Skip("this platform allowed a second bind")
		}
		got := classify.Cause(err)
		if got == nil || got.Code != apierr.AddressConflict {
			t.Fatalf("%v classified as %+v", err, got)
		}
		if _, port, _ := net.SplitHostPort(ln.Addr().String()); !strings.Contains(got.Hint, port) {
			t.Errorf("hint %q does not name port %s", got.Hint, port)
		}
	})

	t.Run("connection refused", func(t *testing.T) {
		ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		addr := ln.Addr().String()
		_ = ln.Close()
		d := net.Dialer{}
		_, err = d.DialContext(t.Context(), "tcp", addr)
		if err == nil {
			t.Skip("something answered on a closed port")
		}
		got := classify.Cause(err)
		if got == nil || got.Code != apierr.Unreachable {
			t.Fatalf("%v classified as %+v", err, got)
		}
	})

	t.Run("unknown interface", func(t *testing.T) {
		_, err := net.InterfaceByName("msn-no-such-if0")
		if err == nil {
			t.Skip("interface exists")
		}
		got := classify.Cause(err)
		if got == nil || got.Code != apierr.InterfaceNotFound {
			t.Fatalf("%v classified as %+v", err, got)
		}
	})

	t.Run("unclassifiable", func(t *testing.T) {
		if classify.Cause(errors.New("checksum mismatch in frame 7")) != nil {
			t.Error("guessed at an unknown error")
		}
	})
}
