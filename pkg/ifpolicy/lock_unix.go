// SPDX-License-Identifier: BUSL-1.1

//go:build unix

package ifpolicy

import (
	"errors"
	"os"
	"syscall"

	"github.com/MustardSeedNetworks/foundation/pkg/securedir"
)

func lockOptions(Trust) securedir.Options { return securedir.Options{} }

// restrictLock makes a lock file left by an older or looser writer owner-only
// again; securedir has already refused one with an untrusted owner.
func restrictLock(file *os.File) error { return file.Chmod(0o600) }

// flock, not fcntl: an flock belongs to the open file description, so two
// writers conflict even inside one process, and the tests are real.
func tryLock(file *os.File) (bool, error) {
	err := syscall.Flock(int(file.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
	switch {
	case err == nil:
		return true, nil
	case errors.Is(err, syscall.EWOULDBLOCK):
		return false, nil
	default:
		return false, err
	}
}

func unlock(file *os.File) error { return syscall.Flock(int(file.Fd()), syscall.LOCK_UN) }
