// SPDX-License-Identifier: BUSL-1.1

package httpserver

import (
	"slices"
	"testing"
)

func TestServiceCertDirs(t *testing.T) {
	t.Parallel()
	seed := ServiceDirNames{Darwin: "seed", Linux: "seed", Windows: "Seed"}
	tests := []struct {
		name        string
		goos        string
		programData string
		names       ServiceDirNames
		want        []string
	}{
		{"darwin", "darwin", "", seed, []string{"/usr/local/seed/certs"}},
		{"linux", "linux", "", seed, []string{"/var/lib/seed/certs"}},
		{"windows", "windows", `C:\ProgramData`, seed, []string{`C:\ProgramData\Seed\certs`}},
		{"windows trailing separator", "windows", `D:\PD\`, seed, []string{`D:\PD\Seed\certs`}},
		{"windows nested name", "windows", `C:\ProgramData`, ServiceDirNames{Windows: "Trellis/data"}, []string{`C:\ProgramData\Trellis\data\certs`}},
		{"windows without a known folder", "windows", "", seed, nil},
		{"no name for this OS", "linux", "", ServiceDirNames{Darwin: "x"}, nil},
		{"unsupported OS", "plan9", "", seed, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got := serviceCertDirs(tt.goos, tt.programData, tt.names)
			if !slices.Equal(got, tt.want) {
				t.Errorf("serviceCertDirs(%q) = %q, want %q", tt.goos, got, tt.want)
			}
		})
	}
}
