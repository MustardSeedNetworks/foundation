// SPDX-License-Identifier: BUSL-1.1

package securedir

import "testing"

func TestHostCommands(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name       string
		cmds       hostCommands
		path       string
		wantRead   string
		wantCreate string
	}{
		{
			"root daemon",
			hostCommands{goos: "darwin"},
			"/usr/local/niac/.niac/auth-setup/setup-code",
			"sudo cat /usr/local/niac/.niac/auth-setup/setup-code",
			"sudo touch /usr/local/niac/.niac/auth-setup/setup-code",
		},
		{
			"service account",
			hostCommands{goos: "linux", account: "niac"},
			"/var/lib/niac/.niac/auth-recovery/recover",
			"sudo -u niac cat /var/lib/niac/.niac/auth-recovery/recover",
			"sudo -u niac touch /var/lib/niac/.niac/auth-recovery/recover",
		},
		{
			"space and quote are quoted",
			hostCommands{goos: "linux"},
			"/srv/my data/o'k",
			`sudo cat '/srv/my data/o'\''k'`,
			`sudo touch '/srv/my data/o'\''k'`,
		},
		{
			"windows",
			hostCommands{goos: "windows", account: `NT AUTHORITY\SYSTEM`},
			`C:\ProgramData\NiAC\auth-setup\it's`,
			`Get-Content -LiteralPath 'C:\ProgramData\NiAC\auth-setup\it''s'`,
			`New-Item -ItemType File -Path 'C:\ProgramData\NiAC\auth-setup\it''s'`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := tt.cmds.read(tt.path); got != tt.wantRead {
				t.Errorf("read = %q, want %q", got, tt.wantRead)
			}
			if got := tt.cmds.create(tt.path); got != tt.wantCreate {
				t.Errorf("create = %q, want %q", got, tt.wantCreate)
			}
		})
	}
}
