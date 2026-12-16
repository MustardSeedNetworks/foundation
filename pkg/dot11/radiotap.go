// SPDX-License-Identifier: BUSL-1.1

package dot11

import "encoding/binary"

// Fixed part of a radiotap header: version, pad, it_len, first present word.
const (
	radiotapFixedLen   = 8
	radiotapPresentOff = 4
	radiotapWordLen    = 4
)

// Present bits this parser reads. Fields above radiotapMaxKnownBit are never
// reached; see parseRadiotap.
const (
	radiotapBitFlags     = 1
	radiotapBitChannel   = 3
	radiotapBitAntSignal = 5
	radiotapBitAntNoise  = 6
	radiotapMaxKnownBit  = 14
	radiotapBitExt       = 31
)

// Radiotap flags field bits.
const (
	radiotapFlagFCS    = 0x10 // the frame still carries its 4-octet FCS
	radiotapFlagBadFCS = 0x40 // the frame failed its FCS check
)

// radiotapFieldLayout is the alignment and size of each field, indexed by its
// present bit. Radiotap aligns every field to its natural boundary relative
// to the start of the header, so a size-only walk misreads every field after
// the first padded one.
var radiotapFieldLayout = [radiotapMaxKnownBit + 1]struct{ align, size int }{
	0:  {8, 8}, // TSFT
	1:  {1, 1}, // flags
	2:  {1, 1}, // rate
	3:  {2, 4}, // channel: frequency, then channel flags
	4:  {2, 2}, // FHSS
	5:  {1, 1}, // dBm antenna signal
	6:  {1, 1}, // dBm antenna noise
	7:  {2, 2}, // lock quality
	8:  {2, 2}, // TX attenuation
	9:  {2, 2}, // dB TX attenuation
	10: {1, 1}, // dBm TX power
	11: {1, 1}, // antenna
	12: {1, 1}, // dB antenna signal
	13: {1, 1}, // dB antenna noise
	14: {2, 2}, // RX flags
}

// radiotap is a parsed radiotap header.
type radiotap struct {
	length int // header size, and so the offset of the 802.11 frame
	hasFCS bool
	radio  Radio
}

// parseRadiotap reads the header a monitor interface prepends to every frame.
//
// Fields are optional and follow in present-bit order, so the offset of each
// depends on the sizes of all before it, and a field this parser cannot size
// invalidates every offset after it. The walk is bounded to bits 0-14 of the
// first present word for that reason. Those fields always precede any field
// of a later bit or namespace, and they hold everything a receiver reports.
func parseRadiotap(b []byte) (radiotap, bool) {
	if len(b) < radiotapFixedLen || b[0] != 0 {
		return radiotap{}, false
	}
	length := int(binary.LittleEndian.Uint16(b[2:4]))
	if length < radiotapFixedLen || length > len(b) {
		return radiotap{}, false
	}

	// An extended header carries several present words; field data begins
	// after the last.
	present := binary.LittleEndian.Uint32(b[radiotapPresentOff:])
	off := radiotapPresentOff
	for word := present; ; {
		off += radiotapWordLen
		if word&(1<<radiotapBitExt) == 0 {
			break
		}
		if off+radiotapWordLen > length {
			return radiotap{}, false
		}
		word = binary.LittleEndian.Uint32(b[off:])
	}

	rt := radiotap{length: length}
	for bit := range radiotapMaxKnownBit + 1 {
		if present&(1<<uint(bit)) == 0 {
			continue
		}
		layout := radiotapFieldLayout[bit]
		off = alignUp(off, layout.align)
		if off+layout.size > length {
			return radiotap{}, false
		}
		switch bit {
		case radiotapBitFlags:
			rt.hasFCS = b[off]&radiotapFlagFCS != 0
			rt.radio.BadFCS = b[off]&radiotapFlagBadFCS != 0
		case radiotapBitChannel:
			rt.radio.FreqMHz = int(binary.LittleEndian.Uint16(b[off:]))
			rt.radio.Band, rt.radio.Channel = BandAndChannel(rt.radio.FreqMHz)
		case radiotapBitAntSignal:
			rt.radio.SignalDBm = signedDBm(b[off])
			rt.radio.HasSignal = true
		case radiotapBitAntNoise:
			rt.radio.NoiseDBm = signedDBm(b[off])
			rt.radio.HasNoise = true
		}
		off += layout.size
	}
	return rt, true
}

func alignUp(off, align int) int {
	if rem := off % align; rem != 0 {
		off += align - rem
	}
	return off
}

// signedDBm reads a radiotap dBm field, a two's-complement signed octet.
func signedDBm(v byte) int {
	if v >= 0x80 {
		return int(v) - 0x100
	}
	return int(v)
}
