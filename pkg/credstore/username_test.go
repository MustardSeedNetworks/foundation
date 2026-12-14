// SPDX-License-Identifier: BUSL-1.1

package credstore

import (
	"errors"
	"strings"
	"testing"
)

func TestValidateUsername(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name     string
		username string
		ok       bool
	}{
		{"default", "admin", true},
		{"one rune", "a", true},
		{"sixty-four runes", strings.Repeat("é", MaxUsernameRunes), true},
		{"punctuation", "net.ops-01_admin@site", true},
		{"empty", "", false},
		{"sixty-five runes", strings.Repeat("a", MaxUsernameRunes+1), false},
		{"inner space", "net ops", false},
		{"leading space", " admin", false},
		{"tab", "admin\t", false},
		{"no-break space", "net ops", false},
		{"control", "ad\x00min", false},
		{"invalid utf-8", "ad\xffmin", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			err := ValidateUsername(tt.username)
			if tt.ok && err != nil {
				t.Fatalf("ValidateUsername(%q) = %v, want nil", tt.username, err)
			}
			if !tt.ok && !errors.Is(err, ErrUsername) {
				t.Fatalf("ValidateUsername(%q) = %v, want ErrUsername", tt.username, err)
			}
		})
	}
}
