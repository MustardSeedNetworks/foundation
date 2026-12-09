// SPDX-License-Identifier: BUSL-1.1

//go:build darwin

package license

import (
	"context"
	"errors"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// The licence binds to this value, so the in-process read must return exactly
// what the ioreg probe it replaced returned on the same machine.
func TestGetCPUSerialMatchesIOPlatformUUID(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "ioreg", "-rd1", "-c", "IOPlatformExpertDevice").Output()
	if err != nil {
		t.Fatalf("ioreg: %v", err)
	}
	want, err := parseIOPlatformUUID(string(out))
	if err != nil {
		t.Fatal(err)
	}

	got, err := getCPUSerial()
	if err != nil {
		t.Fatalf("getCPUSerial: %v", err)
	}
	if got != want {
		t.Fatalf("getCPUSerial() = %q, ioreg IOPlatformUUID = %q", got, want)
	}
}

// parseIOPlatformUUID is the parser the removed ioreg probe used.
func parseIOPlatformUUID(out string) (string, error) {
	for line := range strings.SplitSeq(out, "\n") {
		if !strings.Contains(line, `"IOPlatformUUID"`) {
			continue
		}
		if _, value, ok := strings.Cut(line, "="); ok {
			if uuid := strings.Trim(strings.TrimSpace(value), `"`); uuid != "" {
				return uuid, nil
			}
		}
	}
	return "", errors.New("IOPlatformUUID not in ioreg output")
}
