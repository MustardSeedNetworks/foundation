// SPDX-License-Identifier: BUSL-1.1

//go:build !unix

package supportbundle_test

import "io/fs"

// ownerUID is never reached off unix: the tests that call it skip there.
func ownerUID(fs.FileInfo) int { return -1 }
