// SPDX-License-Identifier: BUSL-1.1

package atomicfile_test

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/MustardSeedNetworks/foundation/pkg/atomicfile"
)

func TestWriteFile(t *testing.T) {
	for _, tc := range []struct {
		name     string
		existing string
	}{
		{"creates", ""},
		{"replaces", "old contents that are longer than the new"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "config.json")
			if tc.existing != "" {
				if err := os.WriteFile(path, []byte(tc.existing), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			if err := atomicfile.WriteFile(path, []byte("new"), 0o640); err != nil {
				t.Fatal(err)
			}
			assertFile(t, path, "new", 0o640)
			assertNoScratch(t, dir)
		})
	}
}

// TestWriteFileModeIgnoresUmask: the caller's perm is the file's mode, even
// where the umask would narrow it at create.
func TestWriteFileModeIgnoresUmask(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state")
	if err := atomicfile.WriteFile(path, []byte("x"), 0o666); err != nil {
		t.Fatal(err)
	}
	assertFile(t, path, "x", 0o666)
}

func TestWriteFileFollowsSymlink(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "real", "config.json")
	if err := os.Mkdir(filepath.Dir(target), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(target, []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "config.json")
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	if err := atomicfile.WriteFile(link, []byte("new"), 0o600); err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Lstat(link); err != nil || fi.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("the link was replaced by a file: %v", err)
	}
	assertFile(t, target, "new", 0o600)
}

func TestWriteFileErrors(t *testing.T) {
	dir := t.TempDir()
	if err := atomicfile.WriteFile(filepath.Join(dir, "missing", "f"), []byte("x"), 0o600); err == nil {
		t.Error("a missing directory was accepted")
	}
	if err := os.Mkdir(filepath.Join(dir, "sub"), 0o700); err != nil {
		t.Fatal(err)
	}
	// Renaming a file over a directory fails, and leaves no scratch file.
	if err := atomicfile.WriteFile(filepath.Join(dir, "sub"), []byte("x"), 0o600); err == nil {
		t.Error("a directory was replaced")
	}
	assertNoScratch(t, dir)
}

func TestWriteFileIn(t *testing.T) {
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "sub"), 0o700); err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()

	for _, name := range []string{"top", "sub/nested", "./sub/../top2"} {
		if err := atomicfile.WriteFileIn(root, name, []byte(name), 0o600); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		assertFile(t, filepath.Join(dir, filepath.Clean(name)), name, 0o600)
	}
	for _, name := range []string{"", ".", "..", "../escape", "sub/", "/abs"} {
		if err := atomicfile.WriteFileIn(root, name, []byte("x"), 0o600); err == nil {
			t.Errorf("%q was written", name)
		}
	}
	if _, err := os.Stat(filepath.Join(filepath.Dir(dir), "escape")); err == nil {
		t.Error("a write escaped the root")
	}
	assertNoScratch(t, dir)
	assertNoScratch(t, filepath.Join(dir, "sub"))
}

func assertFile(t *testing.T, path, want string, perm os.FileMode) {
	t.Helper()
	got, err := os.ReadFile(path)
	if err != nil || string(got) != want {
		t.Fatalf("%s = %q, %v; want %q", path, got, err, want)
	}
	if runtime.GOOS == "windows" {
		return
	}
	if fi, err := os.Stat(path); err != nil || fi.Mode().Perm() != perm {
		t.Errorf("%s mode %v, want %v", path, fi.Mode().Perm(), perm)
	}
}

func assertNoScratch(t *testing.T, dir string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.Contains(e.Name(), ".tmp-") {
			t.Errorf("scratch file %s left behind", e.Name())
		}
	}
}
