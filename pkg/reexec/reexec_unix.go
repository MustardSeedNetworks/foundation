// SPDX-License-Identifier: BUSL-1.1

//go:build unix

package reexec

import (
	"fmt"
	"os"
	"syscall"
)

// Exec replaces the process with a fresh run of its own executable, given
// args (os.Args[1:] to start exactly as before) and the current environment.
// It returns only on failure.
func Exec(args []string) error {
	exe, err := os.Executable()
	if err != nil {
		return fmt.Errorf("reexec: find the running executable: %w", err)
	}
	path := executablePath(exe)
	if err = syscall.Exec(path, append([]string{path}, args...), os.Environ()); err != nil {
		return fmt.Errorf("reexec: exec %s: %w", path, err)
	}
	return nil
}
