// SPDX-License-Identifier: BUSL-1.1

package ifpolicy

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"time"

	"github.com/MustardSeedNetworks/foundation/pkg/securedir"
)

// ErrBusy means another writer held the file's lock for longer than
// [lockTimeout]; nothing was written.
var ErrBusy = errors.New("interface policy file is being edited by another writer")

const (
	lockTimeout = 10 * time.Second
	lockRetry   = 10 * time.Millisecond
	// maxLostCreates bounds how often a lock create that lost a race is
	// retried (see openLock) before the not-exist error is believed.
	maxLostCreates = 5
)

// lockFile takes the writer's lock for path: an exclusive lock on a sibling
// file, never on path itself, since every edit renames a new file over path.
// The lock file is owner-only (securedir creates it 0600, or with a protected
// descriptor, and refuses a link in its place), so the unprivileged service
// account cannot open it and hold the lock to stall the root helper.
func lockFile(path string, trust Trust) (func(), error) {
	opts := lockOptions(trust)
	dir, err := securedir.Canonical(filepath.Dir(path), opts)
	if err != nil {
		return nil, fmt.Errorf("lock %s: %w", path, err)
	}
	lockPath := filepath.Join(dir, "."+filepath.Base(path)+".lock")
	deadline := time.Now().Add(lockTimeout)
	lostCreates := 0
	for {
		file, err := openLock(lockPath, opts)
		if errors.Is(err, fs.ErrNotExist) && lostCreates < maxLostCreates {
			lostCreates++
			time.Sleep(lockRetry)
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("open lock %s: %w", lockPath, err)
		}
		locked, lockErr := tryLock(file)
		if lockErr != nil {
			_ = file.Close()
			return nil, fmt.Errorf("lock %s: %w", lockPath, lockErr)
		}
		if locked {
			return func() {
				_ = unlock(file)
				_ = file.Close()
			}, nil
		}
		_ = file.Close()
		if time.Now().After(deadline) {
			return nil, fmt.Errorf("%w: %s", ErrBusy, lockPath)
		}
		time.Sleep(lockRetry)
	}
}

// openLock opens the lock file, creating it owner-only. macOS answers
// concurrent openat(O_CREAT) calls for a name that does not exist yet with
// ENOENT for some of them, so the first edits two writers ever make can see
// fs.ErrNotExist here; lockFile retries that a few times.
func openLock(lockPath string, opts securedir.Options) (*os.File, error) {
	file, err := securedir.OpenFile(lockPath, os.O_RDWR|os.O_CREATE, opts)
	if err != nil {
		return nil, err
	}
	if err = restrictLock(file); err != nil {
		_ = file.Close()
		return nil, err
	}
	return file, nil
}
