// SPDX-License-Identifier: BUSL-1.1

package ifpolicy_test

import (
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"github.com/MustardSeedNetworks/foundation/pkg/ifpolicy"
)

func TestNamesParse(t *testing.T) {
	tests := []struct {
		text    string
		wantErr bool
	}{
		{text: "eth0"},
		{text: "en16"},
		{text: "Ethernet 2"},
		{text: "", wantErr: true},
		{text: " eth0", wantErr: true},
		{text: "eth0 ", wantErr: true},
		{text: "#eth0", wantErr: true},
		{text: "eth\n0", wantErr: true},
		{text: "eth\x000", wantErr: true},
		{text: strings.Repeat("x", 257), wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.text, func(t *testing.T) {
			got, err := ifpolicy.Names{}.Parse(tt.text)
			if (err != nil) != tt.wantErr {
				t.Fatalf("Parse(%q) = %q, %v; want error %v", tt.text, got, err, tt.wantErr)
			}
		})
	}
}

func TestNamesValidate(t *testing.T) {
	if err := (ifpolicy.Names{}).Validate([]string{"eth0", "eth1"}); err != nil {
		t.Fatalf("Validate(distinct) = %v", err)
	}
	if err := (ifpolicy.Names{}).Validate([]string{"eth0", "eth1", "eth0"}); err == nil {
		t.Fatal("Validate(duplicate) = nil, want an error")
	}
}

// hashy formats every entry with a leading #, which the file would read back
// as a comment: the approval would be written and then silently not exist.
type hashy struct{ ifpolicy.Names }

func (hashy) Parse(text string) (string, error) { return strings.TrimPrefix(text, "#"), nil }
func (hashy) Format(name string) string         { return "#" + name }

func TestEntriesThatWouldReadBackAsCommentsAreRefused(t *testing.T) {
	file := ifpolicy.File[string]{
		Path: filepath.Join(t.TempDir(), "policy.conf"), Trust: ifpolicy.ProcessTrust(), Codec: hashy{},
	}
	if _, err := file.Add("eth0"); !errors.Is(err, ifpolicy.ErrUnreadable) {
		t.Fatalf("Add() = %v, want ErrUnreadable", err)
	}
	if _, _, err := file.Replace("eth0"); !errors.Is(err, ifpolicy.ErrUnreadable) {
		t.Fatalf("Replace() = %v, want ErrUnreadable", err)
	}
	if _, err := ifpolicy.ParseRequest[string](hashy{}, "add #eth0"); !errors.Is(err, ifpolicy.ErrUnreadable) {
		t.Fatalf("ParseRequest() = %v, want ErrUnreadable", err)
	}
}
