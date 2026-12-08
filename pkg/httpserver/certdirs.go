// SPDX-License-Identifier: BUSL-1.1

package httpserver

import (
	"path"
	"runtime"
	"strings"
)

// ServiceDirNames are the directory names a product's installed service uses
// on each OS. They are the product's, not foundation's: seed is "seed" on
// Unix and "Seed" on Windows, trellis keeps its certificates one level down
// at "Trellis\data". An empty name means the product ships no service on that
// OS. A name may hold a path separator to nest deeper.
type ServiceDirNames struct {
	Darwin  string
	Linux   string
	Windows string
}

// ServiceCertDirs returns the conventional installed-service certificate
// directory for the OS this binary runs on, ready to append to
// [Locator.Candidates]. It is empty when names has none for this OS.
//
//   - macOS: /usr/local/<name>/certs (launchd WorkingDirectory is /usr/local/<name>)
//   - Linux: /var/lib/<name>/certs (systemd WorkingDirectory is /var/lib/<name>)
//   - Windows: %ProgramData%\<name>\certs, with ProgramData from the Known
//     Folder API, not the environment
func ServiceCertDirs(names ServiceDirNames) []string {
	return serviceCertDirs(runtime.GOOS, programData(), names)
}

// serviceCertDirs is [ServiceCertDirs] with the OS and %ProgramData% as
// input, so every OS's layout is testable on any host.
func serviceCertDirs(goos, programDataDir string, names ServiceDirNames) []string {
	switch goos {
	case "darwin":
		if names.Darwin != "" {
			return []string{path.Join("/usr/local", names.Darwin, certsDirName)}
		}
	case "linux":
		if names.Linux != "" {
			return []string{path.Join("/var/lib", names.Linux, certsDirName)}
		}
	case "windows":
		if names.Windows != "" && programDataDir != "" {
			name := strings.ReplaceAll(names.Windows, "/", `\`)
			return []string{strings.TrimRight(programDataDir, `\`) + `\` + name + `\` + certsDirName}
		}
	}
	return nil
}
