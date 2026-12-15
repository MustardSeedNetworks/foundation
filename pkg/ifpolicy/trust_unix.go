// SPDX-License-Identifier: BUSL-1.1

//go:build unix

package ifpolicy

import (
	"errors"
	"fmt"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"syscall"

	"github.com/MustardSeedNetworks/foundation/pkg/securedir"
)

// Trust says whose files count as the operator's.
type Trust struct{ uid uint32 }

// OperatorTrust accepts files owned by root.
func OperatorTrust() Trust { return Trust{} }

// TrustUID accepts files owned by uid in place of root, so tests can use files
// they own. A product's daemon and CLI never call it.
func TrustUID(uid uint32) Trust { return Trust{uid: uid} }

// ProcessTrust accepts files owned by this process's effective uid: root for
// an installed daemon, the user for one run by hand on a file of their own.
func ProcessTrust() Trust {
	euid := os.Geteuid()
	if euid < 0 || euid > math.MaxUint32 {
		return OperatorTrust()
	}
	return Trust{uid: uint32(euid)}
}

// CanWrite reports whether this process writes files trust accepts: a file it
// creates is owned by its effective uid. A daemon that cannot must not record
// an approval, since it would write a file it then ignores.
func CanWrite(trust Trust) bool { return int64(os.Geteuid()) == int64(trust.uid) }

// openTrusted opens the file through securedir, which refuses a link at the
// file and checks every directory above it (trusted owner, no one else able
// to write), then judges the open file, not the path: owned by trust's uid
// and writable by no one else. Nothing can be swapped between the check and
// the read. A refused path is ErrUntrusted; a missing one fs.ErrNotExist.
func openTrusted(path string, trust Trust) (*os.File, error) {
	dir, err := securedir.Canonical(filepath.Dir(path), securedir.Options{})
	if err != nil {
		return nil, classify(path, err)
	}
	file, err := securedir.OpenFile(filepath.Join(dir, filepath.Base(path)), os.O_RDONLY, securedir.Options{})
	if err != nil {
		return nil, classify(path, err)
	}
	if trustErr := checkTrusted(file, trust); trustErr != nil {
		_ = file.Close()
		return nil, untrusted(path, trustErr)
	}
	return file, nil
}

func classify(path string, err error) error {
	if errors.Is(err, securedir.ErrUntrustedOwner) ||
		errors.Is(err, securedir.ErrReparsePoint) ||
		errors.Is(err, securedir.ErrUnsafeAccess) {
		return untrusted(path, err)
	}
	return err
}

func checkTrusted(file *os.File, trust Trust) error {
	info, err := file.Stat()
	if err != nil {
		return err
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return errors.New("cannot read file ownership")
	}
	return judgeTrust(info.Mode(), stat.Uid, trust.uid)
}

// judgeTrust is the whole decision: a regular file, owned by the operator
// account, that no one else can write. Reading is not restricted, so an
// unprivileged service account can load what root wrote.
func judgeTrust(mode fs.FileMode, uid, owner uint32) error {
	if !mode.IsRegular() {
		return errors.New("not a regular file")
	}
	if uid != owner {
		return fmt.Errorf("owned by uid %d, want uid %d", uid, owner)
	}
	if mode.Perm()&0o022 != 0 {
		return fmt.Errorf("mode %04o lets group or others write it; remove that with chmod go-w", mode.Perm())
	}
	return nil
}

// createReadableTemp makes the temporary file and sets its mode explicitly,
// so a restrictive umask cannot leave the service account unable to read
// what root wrote.
func createReadableTemp(root *os.Root, _, name string) (*os.File, error) {
	file, err := root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return nil, err
	}
	if err = file.Chmod(filePerm); err != nil {
		_ = file.Close()
		return nil, err
	}
	return file, nil
}
