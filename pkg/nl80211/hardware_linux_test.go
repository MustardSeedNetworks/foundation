// SPDX-License-Identifier: BUSL-1.1

//go:build linux

package nl80211

import (
	"context"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/MustardSeedNetworks/foundation/pkg/dot11"
)

// TestHardwareScan scans with a real radio. It runs only when
// NL80211_TEST_INTERFACE names a station interface, for example
//
//	NL80211_TEST_INTERFACE=wlan0 go test -run TestHardwareScan -v ./pkg/nl80211
//
// As root it triggers a fresh scan; without CAP_NET_ADMIN it checks that the
// trigger is refused as a permission error and reads the kernel's last
// results instead, as an unprivileged caller would.
func TestHardwareScan(t *testing.T) {
	name := os.Getenv("NL80211_TEST_INTERFACE")
	if name == "" {
		t.Skip("NL80211_TEST_INTERFACE not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()

	c, err := Dial()
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer func() { _ = c.Close() }()

	ifi := findInterface(ctx, t, c, name)

	start := time.Now()
	switch err := c.TriggerScan(ctx, ifi.Index); {
	case err == nil:
		t.Logf("triggered scan finished in %s", time.Since(start).Round(time.Millisecond))
	case errors.Is(err, os.ErrPermission):
		t.Logf("trigger refused without CAP_NET_ADMIN (%v); reading the last results", err)
		if os.Getenv("NL80211_TEST_AWAIT") != "" {
			awaitOtherScan(ctx, t, c, ifi.Index)
		}
	default:
		t.Fatalf("TriggerScan: %v", err)
	}

	table, err := c.ScanResults(ctx, ifi.Index)
	if err != nil {
		t.Fatalf("ScanResults: %v", err)
	}
	if len(table) == 0 {
		t.Fatal("ScanResults returned no BSS")
	}
	associated := 0
	for _, b := range table {
		if b.HasSignalMBm && b.SignalMBm >= 0 {
			t.Errorf("%s: signal %d mBm is not negative", b.BSSID, b.SignalMBm)
		}
		if b.FreqMHz < 2400 || b.FreqMHz > 7200 {
			t.Errorf("%s: frequency %d MHz outside 2.4-7.1 GHz", b.BSSID, b.FreqMHz)
		}
		if b.Associated {
			associated++
		}
		bss := dot11.ParseBSS(b.IEs, b.Capability, b.FreqMHz)
		t.Logf("%s %5d MHz %6.2f dBm ch %3d assoc=%-5v %q",
			b.BSSID, b.FreqMHz, float64(b.SignalMBm)/100, bss.Channel, b.Associated, bss.SSID)
	}
	if associated > 1 {
		t.Errorf("%d BSS marked associated, want at most 1", associated)
	}
	t.Logf("%d BSS on %s (index %d, wiphy %d), %d associated", len(table), ifi.Name, ifi.Index, ifi.Wiphy, associated)
}

// awaitOtherScan waits, unprivileged, for a scan something else triggers on
// the interface (NL80211_TEST_AWAIT set; run `nmcli device wifi rescan`
// meanwhile), which exercises the subscription and notification filter a
// root run would.
func awaitOtherScan(ctx context.Context, t *testing.T, c *Client, ifindex uint32) {
	t.Helper()
	listener, err := c.subscribe()
	if err != nil {
		t.Fatalf("subscribe: %v", err)
	}
	defer func() { _ = listener.Close() }()
	start := time.Now()
	if err := waitForScan(ctx, listener, ifindex); err != nil {
		t.Fatalf("waitForScan: %v", err)
	}
	t.Logf("another process's scan finished after %s", time.Since(start).Round(time.Millisecond))
}

func findInterface(ctx context.Context, t *testing.T, c *Client, name string) Interface {
	t.Helper()
	list, err := c.Interfaces(ctx)
	if err != nil {
		t.Fatalf("Interfaces: %v", err)
	}
	for _, ifi := range list {
		t.Logf("interface %+v station=%v", ifi, ifi.Station())
		if ifi.Name == name {
			if !ifi.Station() {
				t.Fatalf("%s is not a station interface", name)
			}
			return ifi
		}
	}
	t.Fatalf("no wireless interface %s", name)
	return Interface{}
}
