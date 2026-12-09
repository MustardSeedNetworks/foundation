// SPDX-License-Identifier: BUSL-1.1

package reexec

import "testing"

func TestExecutablePath(t *testing.T) {
	t.Parallel()
	tests := map[string]string{
		"/usr/bin/niac":           "/usr/bin/niac",
		"/usr/bin/niac (deleted)": "/usr/bin/niac",
		"/opt/my app/niac":        "/opt/my app/niac",
	}
	for in, want := range tests {
		if got := executablePath(in); got != want {
			t.Errorf("executablePath(%q) = %q, want %q", in, got, want)
		}
	}
}
