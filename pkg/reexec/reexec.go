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
// restarts its runtime inside the running service instead.
package reexec

import (
	"errors"
	"strings"
)

// ErrUnsupported means this platform cannot replace a running process image.
var ErrUnsupported = errors.New("reexec: replacing the running process is not supported on this platform")

// deletedSuffix is what Linux appends to /proc/self/exe once a package
// upgrade has replaced the binary the process was started from.
const deletedSuffix = " (deleted)"

// executablePath is the path to run: the file now at the path the process was
// started from, which after an upgrade is the new binary.
func executablePath(exe string) string {
	return strings.TrimSuffix(exe, deletedSuffix)
}
