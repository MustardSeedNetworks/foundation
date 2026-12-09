// SPDX-License-Identifier: BUSL-1.1

package securedir

import (
	"os/user"
	"runtime"
	"strings"
)

// ReadCommand is the command an administrator runs on this host to print a
// file inside a private directory this process owns: `sudo cat` when the
// process runs as root, `sudo -u <account> cat` when it runs as a service
// account, and an administrator PowerShell `Get-Content` on Windows (the
// directory grants BUILTIN\Administrators). Products show it next to a
// setup code or recovery token so nobody has to work out how to reach a file
// only the daemon's account can read.
func ReadCommand(path string) string { return processCommands().read(path) }

// CreateCommand is the command an administrator runs on this host to create
// an empty file inside a private directory this process owns, owned by an
// account the directory trusts (a recovery trigger, for example).
func CreateCommand(path string) string { return processCommands().create(path) }

type hostCommands struct {
	goos string
	// account is the process's user name; empty means root.
	account string
}

func processCommands() hostCommands {
	c := hostCommands{goos: runtime.GOOS}
	if u, err := user.Current(); err == nil && u.Uid != "0" {
		c.account = u.Username
	}
	return c
}

func (c hostCommands) read(path string) string {
	if c.goos == "windows" {
		return "Get-Content -LiteralPath " + powershellQuote(path)
	}
	return c.sudo() + "cat " + shellQuote(path)
}

func (c hostCommands) create(path string) string {
	if c.goos == "windows" {
		return "New-Item -ItemType File -Path " + powershellQuote(path)
	}
	return c.sudo() + "touch " + shellQuote(path)
}

func (c hostCommands) sudo() string {
	if c.account == "" {
		return "sudo "
	}
	return "sudo -u " + shellQuote(c.account) + " "
}

// shellQuote quotes s for a POSIX shell only when it needs it, so an ordinary
// path reads as an operator would type it.
func shellQuote(s string) string {
	plain := s != "" && strings.IndexFunc(s, func(r rune) bool {
		return (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') && (r < '0' || r > '9') && !strings.ContainsRune("/._-+:@", r)
	}) < 0
	if plain {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func powershellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", "''") + "'"
}
