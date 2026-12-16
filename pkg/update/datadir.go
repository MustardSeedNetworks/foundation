// SPDX-License-Identifier: BUSL-1.1

package update

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// OpenDataDir opens the data directory as an os.Root, refusing it when its
// final component is a link or not a directory. The service account owns the
// directory and its parent, so it could swap the directory for a link to
// steer the privileged verb; a check by path before opening would race that
// swap. The directory is opened through its parent and then compared with
// what the parent lists under its name, so a swap at any point is caught.
// Every file the verb reads or writes there goes through the returned Root.
func OpenDataDir(dataDir string) (*os.Root, error) {
	parent, err := os.OpenRoot(filepath.Dir(dataDir))
	if err != nil {
		return nil, err
	}
	defer parent.Close()
	name := filepath.Base(dataDir)
	listed, err := parent.Lstat(name)
	if err != nil {
		return nil, err
	}
	if !listed.IsDir() {
		return nil, fmt.Errorf("refusing the data directory %s: it is a link or not a directory", dataDir)
	}
	root, err := parent.OpenRoot(name)
	if err != nil {
		return nil, err
	}
	opened, err := root.Stat(".")
	if err == nil && !os.SameFile(listed, opened) {
		err = fmt.Errorf("refusing the data directory %s: it was replaced while it was opened", dataDir)
	}
	if err != nil {
		return nil, errors.Join(err, root.Close())
	}
	return root, nil
}
