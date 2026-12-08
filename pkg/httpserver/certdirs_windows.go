// SPDX-License-Identifier: BUSL-1.1

//go:build windows

package httpserver

import (
	"os"

	"golang.org/x/sys/windows"
)

// programData is %ProgramData% from the Known Folder API. An environment
// variable is whatever the launching process says, and the service keeps its
// TLS key under this directory; the variable is only the fallback when the
// API fails.
func programData() string {
	if dir, err := windows.KnownFolderPath(windows.FOLDERID_ProgramData, 0); err == nil {
		return dir
	}
	if dir := os.Getenv("ProgramData"); dir != "" {
		return dir
	}
	return `C:\ProgramData`
}
