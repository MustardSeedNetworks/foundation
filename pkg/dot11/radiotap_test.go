// SPDX-License-Identifier: BUSL-1.1

package dot11

import "testing"

func TestParseRadiotapRealFrame(t *testing.T) {
	t.Parallel()
	rt, ok := parseRadiotap(mustHex(t, realBeaconFrame))
	if !ok {
		t.Fatal("parseRadiotap rejected a real header")
	}
	if rt.length != realBeaconRadiotapLen || rt.hasFCS {
		t.Errorf("length/hasFCS = %d/%v, want %d/false", rt.length, rt.hasFCS, realBeaconRadiotapLen)
	}
	if !rt.radio.HasSignal || rt.radio.SignalDBm != -14 || rt.radio.FreqMHz != 2437 || rt.radio.HasNoise {
		t.Errorf("radio = %+v, want -14 dBm on 2437 MHz, no noise", rt.radio)
	}
}

func TestParseRadiotapRejects(t *testing.T) {
	t.Parallel()
	tests := map[string][]byte{
		"empty":                        nil,
		"shorter than the fixed part":  make([]byte, 7),
		"version 1":                    {1, 0, 8, 0, 0, 0, 0, 0},
		"it_len past the buffer":       {0, 0, 64, 0, 0, 0, 0, 0},
		"it_len inside the fixed part": {0, 0, 4, 0, 0, 0, 0, 0},
		// An extended present bitmap whose next word lies past it_len.
		"extension word cut": {0, 0, 8, 0, 0, 0, 0, 0x80},
		// Channel (bit 3) declared but it_len ends before it.
		"field past it_len": {0, 0, 10, 0, 0x08, 0, 0, 0, 0x85, 0x09},
	}
	for name, in := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if _, ok := parseRadiotap(in); ok {
				t.Fatal("parseRadiotap accepted a malformed header")
			}
		})
	}
}

// TestParseRadiotapAlignment checks alignment is measured from the start of
// the header: with flags at offset 8, the channel field pads to offset 10,
// and with an extended present word the data starts after it.
func TestParseRadiotapAlignment(t *testing.T) {
	t.Parallel()
	tests := map[string][]byte{
		"padded channel": {0, 0, 16, 0, 0x6a, 0, 0, 0,
			radiotapFlagFCS, 0, 0x85, 0x09, 0xa0, 0x00, 0xc4, 0xa1},
		"extended present word": {0, 0, 20, 0, 0x6a, 0, 0, 0x80, 0, 0, 0, 0,
			radiotapFlagFCS, 0, 0x85, 0x09, 0xa0, 0x00, 0xc4, 0xa1},
	}
	for name, in := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			rt, ok := parseRadiotap(in)
			if !ok {
				t.Fatal("parseRadiotap rejected the header")
			}
			r := rt.radio
			if !rt.hasFCS || r.FreqMHz != 2437 || r.Channel != 6 || r.SignalDBm != -60 || r.NoiseDBm != -95 ||
				!r.HasSignal || !r.HasNoise {
				t.Errorf("radiotap = %+v, want FCS, 2437 MHz, -60/-95 dBm", rt)
			}
		})
	}
}

// TestParseRadiotapStopsAtUnknownField: once a present bit this parser cannot
// size is set, every later offset is unknowable, so the walk reads only the
// fields before it. Signal (bit 5) precedes bit 20 and is still read.
func TestParseRadiotapStopsAtUnknownField(t *testing.T) {
	t.Parallel()
	b := []byte{0, 0, 24, 0, 0x2f, 0x00, 0x10, 0x00} // TSFT|flags|rate|channel|signal|bit 20
	b = append(b, make([]byte, 8)...)                // TSFT at 8
	b = append(b, 0x00, 0x02)                        // flags, rate
	b = append(b, 0x85, 0x09, 0xa0, 0x00)            // channel 2437 at 18
	b = append(b, 0xf2, 0x00)                        // signal -14 at 22, pad
	rt, ok := parseRadiotap(b)
	if !ok || !rt.radio.HasSignal || rt.radio.SignalDBm != -14 {
		t.Errorf("radiotap = %+v ok=%v, want -14 dBm read before the unknown field", rt, ok)
	}
}

func FuzzParseRadiotap(f *testing.F) {
	f.Add(mustHex(f, realBeaconFrame))
	f.Add([]byte{0, 0, 20, 0, 0x6a, 0, 0, 0x80, 0, 0, 0, 0, 0x10, 0, 0x85, 0x09, 0xa0, 0x00, 0xc4, 0xa1})
	f.Add([]byte{0, 0, 12, 0, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff})
	f.Fuzz(func(t *testing.T, data []byte) {
		rt, ok := parseRadiotap(data)
		if ok && (rt.length < radiotapFixedLen || rt.length > len(data)) {
			t.Fatalf("length %d outside 8..%d", rt.length, len(data))
		}
	})
}
