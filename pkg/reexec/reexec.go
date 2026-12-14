// SPDX-License-Identifier: BUSL-1.1

// Package reexec restarts a daemon in place: once the caller has shut down
// gracefully, Exec replaces the process image with a fresh run of the same
// executable and environment, with the arguments the caller names. The process ID does not change, so
// systemd and launchd see a service that kept running (no restart counted, no
// non-zero exit), and an upgraded binary on disk is the one that starts.
//
// The caller must release what the new image will claim before calling Exec:
// listeners, the instance lock and open files. Go opens files close-on-exec,
// so anything left open is closed by the exec, but a lock or socket closed
// only by the exec is released later than a graceful shutdown would.
//
// Windows has no exec; there Exec returns ErrUnsupported and the product
// restarts its runtime inside the running service instead. [Run] does both:
// it is the loop a daemon's main calls, so a restart an administrator asks for
// is a graceful shutdown followed by a fresh run, and the service manager
// (launchd, systemd, the Windows service control manager) sees no failed exit.
package reexec

import (
	"errors"
	"fmt"
	"strings"
)

// ErrUnsupported means this platform cannot replace a running process image.
var ErrUnsupported = errors.New("reexec: replacing the running process is not supported on this platform")

// ErrRestart is what a daemon's run function returns once it has shut down
// gracefully because an administrator asked for a restart.
var ErrRestart = errors.New("reexec: restart requested")

// Run calls runOnce until it returns anything but [ErrRestart], and returns
// that. After ErrRestart it re-executes the binary with args (os.Args[1:] to
// start exactly as before): same PID, and an upgraded binary on disk is the
// one that starts. Where the platform cannot exec (Windows), it calls runOnce
// again in this process, inside the running service. runOnce must have
// released its listeners, instance lock and open files before it returns
// ErrRestart.
func Run(args []string, runOnce func() error) error {
	return run(args, runOnce, Exec)
}

func run(args []string, runOnce func() error, exec func([]string) error) error {
	for {
		err := runOnce()
		if !errors.Is(err, ErrRestart) {
			return err
		}
		if err = exec(args); !errors.Is(err, ErrUnsupported) {
			return fmt.Errorf("reexec: restart: %w", err)
		}
	}
}

// deletedSuffix is what Linux appends to /proc/self/exe once a package
// upgrade has replaced the binary the process was started from.
const deletedSuffix = " (deleted)"

// executablePath is the path to run: the file now at the path the process was
// started from, which after an upgrade is the new binary.
func executablePath(exe string) string {
	return strings.TrimSuffix(exe, deletedSuffix)
}
