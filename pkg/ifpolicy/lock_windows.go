// SPDX-License-Identifier: BUSL-1.1

package ifpolicy

import (
	"errors"
	"os"

	"golang.org/x/sys/windows"

	"github.com/MustardSeedNetworks/foundation/pkg/securedir"
)

func lockOptions(trust Trust) securedir.Options { return trust.opts }

// restrictLock has nothing to do: securedir attaches a protected descriptor
// for the trusted set when it creates the file, and refuses one it cannot
// show to be private.
func restrictLock(*os.File) error { return nil }

func tryLock(file *os.File) (bool, error) {
	err := windows.LockFileEx(windows.Handle(file.Fd()),
		windows.LOCKFILE_EXCLUSIVE_LOCK|windows.LOCKFILE_FAIL_IMMEDIATELY, 0, 1, 0, &windows.Overlapped{})
	switch {
	case err == nil:
		return true, nil
	case errors.Is(err, windows.ERROR_LOCK_VIOLATION):
		return false, nil
	default:
		return false, err
	}
}

func unlock(file *os.File) error {
	return windows.UnlockFileEx(windows.Handle(file.Fd()), 0, 1, 0, &windows.Overlapped{})
}
