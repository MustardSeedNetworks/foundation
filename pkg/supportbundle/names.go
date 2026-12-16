// SPDX-License-Identifier: BUSL-1.1

package supportbundle

import (
	"fmt"
	"path"
	"strings"
)

// nameSet holds the entry names an archive has carried so far, case folded,
// because macOS and Windows treat "Key" and "key" as one file: a second entry
// that differed only in case would overwrite the first on those hosts.
type nameSet struct {
	files map[string]string
	dirs  map[string]string
}

func newNameSet() *nameSet {
	return &nameSet{files: map[string]string{}, dirs: map[string]string{}}
}

// add checks name and records it. It refuses a repeat of an earlier entry, a
// file where an earlier entry needs a directory, and the reverse.
func (s *nameSet) add(name string) error {
	if err := checkName(name); err != nil {
		return err
	}
	folded := strings.ToLower(name)
	if prior, dup := s.files[folded]; dup {
		return fmt.Errorf("%w: %q repeats %q", ErrArchive, name, prior)
	}
	if prior, isDir := s.dirs[folded]; isDir {
		return fmt.Errorf("%w: %q is a directory of %q", ErrArchive, name, prior)
	}
	for dir := path.Dir(folded); dir != "."; dir = path.Dir(dir) {
		if prior, isFile := s.files[dir]; isFile {
			return fmt.Errorf("%w: %q lies under the file %q", ErrArchive, name, prior)
		}
		if _, seen := s.dirs[dir]; seen {
			break
		}
		s.dirs[dir] = name
	}
	s.files[folded] = name
	return nil
}
