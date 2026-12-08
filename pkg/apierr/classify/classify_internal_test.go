// SPDX-License-Identifier: BUSL-1.1

package classify

import (
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"
	"strings"
	"testing"

	"github.com/MustardSeedNetworks/foundation/pkg/apierr"
)

const exe = "/usr/local/bin/stem"

func tcpAddr() net.Addr { return &net.TCPAddr{IP: net.IPv4(10, 0, 0, 7), Port: 8444} }

// Text-shaped failures, as the cgo dataplane and capture layers return them,
// classified for every platform's hints.
func TestClassifyText(t *testing.T) {
	tests := []struct {
		name    string
		err     error
		code    apierr.Code
		message string
		hints   map[string]string // goos -> substring the hint must contain
	}{
		{
			name: "raw socket refused", err: errors.New("pcap_activate: socket: Operation not permitted"),
			code: apierr.PermissionDenied, message: "privilege to open the network interface",
			hints: map[string]string{
				"linux":   "`sudo setcap cap_net_raw,cap_net_admin+eip /usr/local/bin/stem`",
				"darwin":  "`sudo stem`",
				"windows": "elevated (Administrator) prompt",
			},
		},
		{
			name: "address in use", err: errors.New("bind: address already in use"),
			code: apierr.AddressConflict, message: "The address is already in use",
			hints: map[string]string{"linux": "`sudo ss -ltnup`", "darwin": "lsof", "windows": "`netstat -ano`"},
		},
		{
			name: "interface missing", err: errors.New("SIOCGIFINDEX: No such device"),
			code: apierr.InterfaceNotFound, message: "interface does not exist",
			hints: map[string]string{"linux": "`ip -br link`", "darwin": "`ifconfig -l`", "windows": "`Get-NetAdapter`"},
		},
		{
			name: "address not on host", err: errors.New("bind: cannot assign requested address"),
			code: apierr.Precondition, message: "not assigned to any interface",
			hints: map[string]string{"linux": "`ip -br addr`", "darwin": "`ifconfig`", "windows": "`Get-NetIPAddress`"},
		},
		{
			name: "no route", err: errors.New("connect: no route to host"),
			code: apierr.Unreachable, message: "no route to the peer",
			hints: map[string]string{"linux": "`ip route get <address>`", "darwin": "`route -n get <address>`", "windows": "`Find-NetRoute"},
		},
		{
			name: "refused", err: errors.New("dial tcp: connection refused"),
			code: apierr.Unreachable, message: "refused the connection",
			hints: map[string]string{"linux": "listening", "darwin": "listening", "windows": "listening"},
		},
		{
			name: "timeout", err: errors.New("read: i/o timeout"),
			code: apierr.Unreachable, message: "did not answer in time",
			hints: map[string]string{"linux": "firewall", "darwin": "firewall", "windows": "firewall"},
		},
		{
			name: "read-only", err: errors.New("mkdir /data: read-only file system"),
			code: apierr.Precondition, message: "read-only file system",
			hints: map[string]string{"linux": "remount", "darwin": "remount", "windows": "remount"},
		},
	}
	for _, tc := range tests {
		for _, goos := range []string{"linux", "darwin", "windows"} {
			t.Run(tc.name+"/"+goos, func(t *testing.T) {
				got := classify(tc.err, goos, exe)
				if got == nil {
					t.Fatal("not classified")
				}
				if got.Code != tc.code {
					t.Errorf("code = %s, want %s", got.Code, tc.code)
				}
				if !strings.Contains(strings.ToLower(got.Message), strings.ToLower(tc.message)) {
					t.Errorf("message = %q, want it to contain %q", got.Message, tc.message)
				}
				if !strings.Contains(got.Hint, tc.hints[goos]) {
					t.Errorf("hint = %q, want it to contain %q", got.Hint, tc.hints[goos])
				}
				if !errors.Is(got, tc.err) {
					t.Error("the cause must stay attached for the log")
				}
			})
		}
	}
}

// Structured errors name the thing at fault in the message and the hint.
func TestClassifyStructured(t *testing.T) {
	tests := []struct {
		name    string
		err     error
		goos    string
		code    apierr.Code
		message string
		hint    string
	}{
		{
			name:    "file permission names the path, not setcap",
			err:     &fs.PathError{Op: "open", Path: "/etc/stem/config.yaml", Err: fs.ErrPermission},
			goos:    "linux",
			code:    apierr.PermissionDenied,
			message: "cannot access /etc/stem/config.yaml",
			hint:    "`ls -ld /etc/stem/config.yaml`",
		},
		{
			name:    "windows file permission uses icacls",
			err:     &fs.PathError{Op: "open", Path: `C:\ProgramData\stem\x`, Err: fs.ErrPermission},
			goos:    "windows",
			code:    apierr.PermissionDenied,
			message: `C:\ProgramData\stem\x`,
			hint:    "icacls",
		},
		{
			name:    "missing path",
			err:     &fs.PathError{Op: "stat", Path: "/var/lib/niac/certs/server.crt", Err: fs.ErrNotExist},
			goos:    "linux",
			code:    apierr.NotFound,
			message: "/var/lib/niac/certs/server.crt does not exist",
			hint:    "Check the path",
		},
		{
			name:    "port in use names the port",
			err:     &net.OpError{Op: "listen", Net: "tcp", Addr: tcpAddr(), Err: errors.New("bind: address already in use")},
			goos:    "linux",
			code:    apierr.AddressConflict,
			message: "Address 10.0.0.7:8444 is already in use",
			hint:    "'sport = :8444'",
		},
		{
			name:    "darwin port owner",
			err:     &net.OpError{Op: "listen", Net: "tcp", Addr: tcpAddr(), Err: errors.New("bind: address already in use")},
			goos:    "darwin",
			code:    apierr.AddressConflict,
			message: "10.0.0.7:8444",
			hint:    "`sudo lsof -nP -i :8444`",
		},
		{
			name:    "unreachable names the host",
			err:     &net.OpError{Op: "dial", Net: "tcp", Addr: tcpAddr(), Err: errors.New("connect: network is unreachable")},
			goos:    "linux",
			code:    apierr.Unreachable,
			message: "no route to 10.0.0.7",
			hint:    "`ip route get 10.0.0.7`",
		},
		{
			name:    "deadline",
			err:     fmt.Errorf("probe: %w", os.ErrDeadlineExceeded),
			goos:    "linux",
			code:    apierr.Unreachable,
			message: "did not answer in time",
		},
		{
			name: "binary path unknown still gives a usable command",
			err:  errors.New("socket: operation not permitted"),
			goos: "linux", code: apierr.PermissionDenied,
			message: "privilege",
			hint:    "+eip <path-to-binary>`",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			bin := exe
			if strings.HasPrefix(tc.name, "binary path unknown") {
				bin = ""
			}
			got := classify(tc.err, tc.goos, bin)
			if got == nil {
				t.Fatal("not classified")
			}
			if got.Code != tc.code || !strings.Contains(got.Message, tc.message) || !strings.Contains(got.Hint, tc.hint) {
				t.Errorf("got %s %q / %q", got.Code, got.Message, got.Hint)
			}
		})
	}
}

func TestClassifyPassThroughAndUnknown(t *testing.T) {
	if classify(nil, "linux", exe) != nil {
		t.Error("nil must stay nil")
	}
	if classify(errors.New("frobnicator exploded"), "linux", exe) != nil {
		t.Error("an unknown error must not be guessed at")
	}
	own := apierr.New(apierr.InterfaceNotApproved, "feth0 is not approved.", "`sudo niac attachment-policy add feth0=direct`")
	if got := classify(fmt.Errorf("start: %w", own), "linux", exe); got != own {
		t.Error("an *apierr.Error must pass through unchanged")
	}
	if Cause(nil) != nil {
		t.Error("Cause(nil)")
	}
}
