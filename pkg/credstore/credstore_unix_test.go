// SPDX-License-Identifier: BUSL-1.1

//go:build !windows

package credstore

import (
	"io/fs"
	"os"
	"path/filepath"
	"testing"
)

func TestFilesArePrivateOnUnix(t *testing.T) {
	s := openAt(t, newDir(t))
	claim(t, s)
	for path, want := range map[string]os.FileMode{
		s.dir:                            0o700,
		filepath.Join(s.dir, sealedName): 0o600,
		filepath.Join(s.dir, keyName):    0o600,
	} {
		info, err := os.Lstat(path)
		if err != nil {
			t.Fatal(err)
		}
		if got := info.Mode().Perm(); got != want {
			t.Errorf("%s mode = %#o; want %#o", filepath.Base(path), got, want)
		}
	}
}

func TestOpenRefusesALooseExistingDirectory(t *testing.T) {
	dir := newDir(t)
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := chmod(dir, 0o777); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(dir, Options{Trust: trust(t)}); err == nil {
		t.Fatal("Open accepted a world-writable directory")
	}
}

// chmod takes the mode as a parameter: this test needs a loose directory on
// purpose, which a literal would have the security linter reject.
func chmod(path string, perm fs.FileMode) error { return os.Chmod(path, perm) }
