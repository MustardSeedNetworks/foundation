// SPDX-License-Identifier: BUSL-1.1

package supportbundle

import (
	"errors"
	"testing"
)

func TestCheckName(t *testing.T) {
	tests := []struct {
		name string
		ok   bool
	}{
		{"settings.json", true},
		{".config/app/.license", true},
		{"certs/server.crt", true},
		{"logs/daemon-2026.log", true},
		{"console.json", true},
		{"com10", true},
		{"", false},
		{".", false},
		{"..", false},
		{"../x", false},
		{"a/../b", false},
		{"/abs", false},
		{"a//b", false},
		{"a/", false},
		{`a\b`, false},
		{"C:", false},
		{"c:/windows", false},
		{"stream:$DATA", false},
		{"CON", false},
		{"con.txt", false},
		{"Com1.log", false},
		{"lpt9", false},
		{"COM¹.txt", false},
		{"lpt³", false},
		{"com10", true},
		{"compass.json", true},
		{"conin$", false},
		{"dir/nul.json", false},
		{"dot.", false},
		{"space ", false},
		{"tab\tname", false},
		{"del\x7f", false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := checkName(tc.name)
			if tc.ok && err != nil {
				t.Errorf("checkName(%q) = %v, want ok", tc.name, err)
			}
			if !tc.ok && !errors.Is(err, ErrArchive) {
				t.Errorf("checkName(%q) = %v, want ErrArchive", tc.name, err)
			}
		})
	}
}
