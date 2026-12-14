// SPDX-License-Identifier: BUSL-1.1

package reexec

import (
	"errors"
	"strings"
	"testing"
)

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

func TestRunLoop(t *testing.T) {
	t.Parallel()
	errStop := errors.New("stopped for good")
	errExec := errors.New("exec failed")
	tests := []struct {
		name     string
		results  []error // what successive runs return
		exec     error   // what exec returns
		wantRuns int
		wantErr  error
	}{
		{"a run that ends is the answer", []error{nil}, nil, 1, nil},
		{"a failure is the answer", []error{errStop}, nil, 1, errStop},
		{"where exec is unsupported the run starts again in process", []error{ErrRestart, ErrRestart, errStop}, ErrUnsupported, 3, errStop},
		{"a failed exec is reported", []error{ErrRestart}, errExec, 1, errExec},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			runs := 0
			var gotArgs []string
			err := run([]string{"daemon", "--flag"}, func() error {
				runs++
				return tc.results[runs-1]
			}, func(args []string) error {
				gotArgs = args
				return tc.exec
			})
			if !errors.Is(err, tc.wantErr) || runs != tc.wantRuns {
				t.Fatalf("err=%v runs=%d, want err=%v runs=%d", err, runs, tc.wantErr, tc.wantRuns)
			}
			if gotArgs != nil && strings.Join(gotArgs, " ") != "daemon --flag" {
				t.Fatalf("exec args = %q", gotArgs)
			}
		})
	}
}
