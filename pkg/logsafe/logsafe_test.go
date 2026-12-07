// SPDX-License-Identifier: BUSL-1.1

package logsafe_test

import (
	"errors"
	"testing"

	"github.com/MustardSeedNetworks/foundation/pkg/logsafe"
)

func TestString(t *testing.T) {
	t.Parallel()
	tests := map[string]struct{ in, want string }{
		"plain":           {"eth0", "eth0"},
		"forged record":   {"eth0\nlevel=ERROR msg=forged", "eth0level=ERROR msg=forged"},
		"carriage return": {"a\r\nb", "ab"},
		"other controls":  {"a\tb\x00c\x1b[31md\u0085e", "abc[31mde"},
		"unicode kept":    {"Büro-WLAN ✓", "Büro-WLAN ✓"},
		"empty":           {"", ""},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if got := logsafe.String(tt.in); got != tt.want {
				t.Errorf("String(%q) = %q, want %q", tt.in, got, tt.want)
			}
		})
	}
}

func TestErr(t *testing.T) {
	t.Parallel()
	if got := logsafe.Err(nil); got != "" {
		t.Errorf("Err(nil) = %q", got)
	}
	if got := logsafe.Err(errors.New("lookup 10.0.0.1\nlevel=ERROR")); got != "lookup 10.0.0.1level=ERROR" {
		t.Errorf("Err = %q", got)
	}
}
