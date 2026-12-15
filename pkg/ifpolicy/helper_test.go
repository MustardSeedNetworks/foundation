// SPDX-License-Identifier: BUSL-1.1

//go:build unix

package ifpolicy_test

import (
	"testing"

	"github.com/MustardSeedNetworks/foundation/pkg/ifpolicy"
)

const testUID = 4242

// testRecorder serves a policy file holding existing ("" for none).
func testRecorder(t *testing.T, existing string) ifpolicy.Recorder[mode] {
	t.Helper()
	return ifpolicy.Recorder[mode]{
		File:       modeFile(writeFile(t, existing, filePerm)),
		AllowedUID: testUID,
		Interfaces: func() ([]string, error) { return []string{"eth0", "eth1"}, nil },
	}
}

func TestDecide(t *testing.T) {
	tests := []struct {
		name     string
		existing string
		uid      uint32
		line     string
		want     ifpolicy.Verdict
		wantFile string
	}{
		{name: "direct is recorded", uid: testUID, line: "add eth0=direct", want: ifpolicy.VerdictAdded, wantFile: "eth0=direct\n"},
		{
			name: "trunk is recorded", uid: testUID, line: "add eth1=trunk:200,201",
			want: ifpolicy.VerdictAdded, wantFile: "eth1=trunk:200,201\n",
		},
		{
			name: "access beside an existing trunk", existing: "# lab\neth1=trunk:200\n", uid: testUID,
			line: "add eth1=access:210", want: ifpolicy.VerdictAdded, wantFile: "# lab\neth1=trunk:200\neth1=access:210\n",
		},
		{
			name: "an entry the file holds writes nothing", existing: "eth0=direct\n", uid: testUID,
			line: "add eth0=direct", want: ifpolicy.VerdictPresent, wantFile: "eth0=direct\n",
		},
		{name: "another account is refused", uid: 0, line: "add eth0=direct", want: ifpolicy.VerdictRefused},
		{name: "an interface the host lacks", uid: testUID, line: "add wlan9=direct", want: ifpolicy.VerdictNotFound},
		{name: "a path is not an interface", uid: testUID, line: "add ../../etc/shadow=direct", want: ifpolicy.VerdictNotFound},
		{name: "garbage", uid: testUID, line: "rm -rf /", want: ifpolicy.VerdictInvalid},
		{name: "a VLAN out of range", uid: testUID, line: "add eth0=access:4095", want: ifpolicy.VerdictInvalid},
		{name: "a non-canonical line", uid: testUID, line: "add eth0=access:0200", want: ifpolicy.VerdictInvalid},
		{
			name: "direct beside an existing access approval", existing: "eth0=access:200\n", uid: testUID,
			line: "add eth0=direct", want: ifpolicy.VerdictConflict, wantFile: "eth0=access:200\n",
		},
		{name: "a bare entry has no verb", uid: testUID, line: "eth0=direct", want: ifpolicy.VerdictInvalid},
		{
			name: "replace switches the interface", existing: "# lab\neth0=access:200\n", uid: testUID,
			line: "replace eth0=direct", want: ifpolicy.VerdictChanged, wantFile: "# lab\neth0=direct\n",
		},
		{
			name: "replace with what the file holds writes nothing", existing: "eth1=trunk:200,201\n", uid: testUID,
			line: "replace eth1=trunk:200", want: ifpolicy.VerdictPresent, wantFile: "eth1=trunk:200,201\n",
		},
		{
			name: "remove leaves a commented-out approval alone", existing: "#eth0=direct\neth1=direct\n", uid: testUID,
			line: "remove #eth0=direct", want: ifpolicy.VerdictInvalid, wantFile: "#eth0=direct\neth1=direct\n",
		},
		{
			name: "remove withdraws one approval", existing: "eth0=direct\neth1=trunk:200\n", uid: testUID,
			line: "remove eth1=trunk:200", want: ifpolicy.VerdictRemoved, wantFile: "eth0=direct\n",
		},
		{
			name: "remove may name an interface the host no longer has", existing: "wlan9=direct\neth0=direct\n",
			uid: testUID, line: "remove wlan9=direct", want: ifpolicy.VerdictRemoved, wantFile: "eth0=direct\n",
		},
		{
			name: "remove of an entry the file does not hold", existing: "eth0=direct\n", uid: testUID,
			line: "remove eth0=access:200", want: ifpolicy.VerdictAbsent, wantFile: "eth0=direct\n",
		},
		{
			name: "another account may not remove", existing: "eth0=direct\n", uid: 0,
			line: "remove eth0=direct", want: ifpolicy.VerdictRefused, wantFile: "eth0=direct\n",
		},
		{
			name: "change narrows a trunk", existing: "eth1=trunk:200,201\n", uid: testUID,
			line: "change eth1=trunk:200,201 eth1=trunk:200", want: ifpolicy.VerdictChanged, wantFile: "eth1=trunk:200\n",
		},
		{
			name: "change to an interface the host lacks", existing: "wlan9=direct\n", uid: testUID,
			line: "change wlan9=direct wlan9=access:200", want: ifpolicy.VerdictNotFound, wantFile: "wlan9=direct\n",
		},
		{
			name: "change of an entry the file does not hold", existing: "eth0=direct\n", uid: testUID,
			line: "change eth0=access:200 eth0=direct", want: ifpolicy.VerdictAbsent, wantFile: "eth0=direct\n",
		},
		{
			name: "a malformed file fails without an edit", existing: "eth0=direct\nbogus\n", uid: testUID,
			line: "add eth1=direct", want: ifpolicy.VerdictFailed, wantFile: "eth0=direct\nbogus\n",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			recorder := testRecorder(t, tt.existing)
			reply := recorder.Decide(tt.uid, tt.line)
			if reply.Verdict != tt.want {
				t.Fatalf("verdict = %s (%s), want %s", reply.Verdict, reply.Message, tt.want)
			}
			if reply.Done() != (tt.want == ifpolicy.VerdictAdded || tt.want == ifpolicy.VerdictPresent ||
				tt.want == ifpolicy.VerdictChanged || tt.want == ifpolicy.VerdictRemoved) {
				t.Errorf("Done() = %v for %s", reply.Done(), reply.Verdict)
			}
			assertFile(t, recorder.File.Path, tt.wantFile)
		})
	}
}

func TestDecideRefusesAnUntrustedFile(t *testing.T) {
	recorder := testRecorder(t, "eth1=direct\n")
	setMode(t, recorder.File.Path, 0o666)
	if reply := recorder.Decide(testUID, "add eth0=direct"); reply.Verdict != ifpolicy.VerdictUntrusted {
		t.Fatalf("verdict = %s (%s), want %s", reply.Verdict, reply.Message, ifpolicy.VerdictUntrusted)
	}
}

func TestParseRequest(t *testing.T) {
	tests := []struct {
		line    string
		wantErr bool
	}{
		{line: "add eth0=direct"},
		{line: "replace eth0=access:200"},
		{line: "remove eth0=trunk:200,201"},
		{line: "change eth0=direct eth0=access:200"},
		{line: "eth0=direct", wantErr: true},
		{line: "delete eth0=direct", wantErr: true},
		{line: "add eth0=direct eth1=direct", wantErr: true},
		{line: "add  eth0=direct", wantErr: true},
		{line: "add eth0=direct ", wantErr: true},
		{line: "change eth0=direct", wantErr: true},
		{line: "change eth0=direct eth1=direct", wantErr: true},
		{line: "change eth0=direct eth0=direct", wantErr: true},
		{line: "add eth0=access:0200", wantErr: true},
		{line: "remove /etc/shadow", wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.line, func(t *testing.T) {
			request, err := ifpolicy.ParseRequest[mode](modes{}, tt.line)
			if (err != nil) != tt.wantErr {
				t.Fatalf("ParseRequest(%q) error = %v, want error %v", tt.line, err, tt.wantErr)
			}
			if err == nil && request.Line(modes{}) != tt.line {
				t.Errorf("Line() = %q, want %q", request.Line(modes{}), tt.line)
			}
		})
	}
}

// A name with a space (a Windows friendly name) cannot cross the helper's
// space-separated line; it is refused rather than misread.
func TestParseRequestRefusesASpacedName(t *testing.T) {
	if _, err := ifpolicy.ParseRequest[string](ifpolicy.Names{}, "add Ethernet 2"); err == nil {
		t.Fatal(`ParseRequest("add Ethernet 2") = nil error`)
	}
	if _, err := ifpolicy.ParseRequest[string](ifpolicy.Names{}, "add eth0"); err != nil {
		t.Fatalf(`ParseRequest("add eth0") = %v`, err)
	}
}
