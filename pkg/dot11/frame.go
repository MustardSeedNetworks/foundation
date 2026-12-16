// SPDX-License-Identifier: BUSL-1.1

package dot11

import (
	"encoding/binary"
	"errors"
	"net"
)

// ErrMalformed reports bytes that are not a radiotap-framed 802.11 frame, or
// one too short or corrupt to read a header from. On a monitor interface this
// is an ordinary event, not a fault: drop the frame and read the next.
var ErrMalformed = errors.New("dot11: malformed radiotap or 802.11 frame")

// 802.11 MAC header layout (IEEE 802.11-2020 9.2.3).
const (
	macLen          = 6
	fcsLen          = 4
	addr1Off        = 4
	addr2Off        = 10
	addr3Off        = 16
	shortHeaderLen  = addr2Off // frame control, duration, Address 1: ACK, CTS
	pairHeaderLen   = addr3Off // ... and Address 2: RTS, PS-Poll, BlockAck
	threeAddrHdrLen = 24       // management and data frames
	htControlLen    = 4        // +HTC, in a management frame with Order set
	beaconFixedLen  = 12       // timestamp(8) + beacon interval(2) + capability(2)
	capabilityOff   = 10       // within the beacon fixed parameters
)

// Frame control fields: octet 0 holds version (bits 0-1), type (2-3) and
// subtype (4-7); octet 1 holds the flags.
const (
	fcVersionMask  = 0x03
	fcTypeShift    = 2
	fcTypeMask     = 0x03
	fcSubtypeShift = 4
	flagToDS       = 0x01
	flagFromDS     = 0x02
	flagRetry      = 0x08
	flagProtected  = 0x40
	flagOrder      = 0x80
	typeManagement = 0
	typeControl    = 1
	typeData       = 2
)

// controlWithTA is the set of control subtypes that carry a transmitter
// address: BlockAckReq (8), BlockAck (9), PS-Poll (10), RTS (11), CF-End (14)
// and CF-End+CF-Ack (15).
const controlWithTA = 1<<8 | 1<<9 | 1<<10 | 1<<11 | 1<<14 | 1<<15

// managementKinds maps a management subtype to its kind.
var managementKinds = [16]Kind{
	0:  KindAssocRequest,
	1:  KindAssocResponse,
	2:  KindReassocRequest,
	3:  KindReassocResponse,
	4:  KindProbeRequest,
	5:  KindProbeResponse,
	8:  KindBeacon,
	10: KindDisassoc,
	11: KindAuth,
	12: KindDeauth,
	13: KindAction,
	14: KindAction, // Action No Ack
}

// Decode parses one radiotap-framed 802.11 frame, the DLT_IEEE802_11_RADIO
// link type a Linux monitor interface delivers. A trailing FCS the radiotap
// flags announce is removed before the body is read.
func Decode(data []byte) (*Frame, error) {
	rt, ok := parseRadiotap(data)
	if !ok {
		return nil, ErrMalformed
	}
	b := data[rt.length:]
	if rt.hasFCS {
		if len(b) < fcsLen {
			return nil, ErrMalformed
		}
		b = b[:len(b)-fcsLen]
	}
	f, ok := parseFrame(b, rt.radio.FreqMHz)
	if !ok {
		return nil, ErrMalformed
	}
	f.Radio = rt.radio
	return f, nil
}

// parseFrame decodes an 802.11 MAC frame without radiotap or FCS. freqMHz is
// the receive frequency, 0 when unknown.
func parseFrame(b []byte, freqMHz int) (*Frame, bool) {
	if len(b) < shortHeaderLen || b[0]&fcVersionMask != 0 {
		return nil, false
	}
	ftype := (b[0] >> fcTypeShift) & fcTypeMask
	subtype := b[0] >> fcSubtypeShift
	flags := b[1]
	f := &Frame{
		ToDS:      flags&flagToDS != 0,
		FromDS:    flags&flagFromDS != 0,
		Retry:     flags&flagRetry != 0,
		Protected: flags&flagProtected != 0,
	}

	switch ftype {
	case typeManagement, typeData:
		if len(b) < threeAddrHdrLen {
			return nil, false
		}
		f.Receiver, f.Transmitter, f.BSSID = mac(b, addr1Off), mac(b, addr2Off), mac(b, addr3Off)
		if ftype == typeData {
			f.Kind = KindData
			break
		}
		f.Kind = managementKinds[subtype]
		if f.Kind == KindBeacon || f.Kind == KindProbeResponse {
			hdr := threeAddrHdrLen
			if flags&flagOrder != 0 {
				hdr += htControlLen
			}
			f.BSS = parseBeaconBody(b[min(hdr, len(b)):], freqMHz)
		}
	case typeControl:
		f.Receiver = mac(b, addr1Off)
		if controlWithTA&(1<<subtype) != 0 && len(b) >= pairHeaderLen {
			f.Transmitter = mac(b, addr2Off)
		}
	}
	// Extension frames (type 3) use another header layout and are reported
	// as KindOther with no addresses.
	return f, true
}

// parseBeaconBody decodes the fixed parameters and elements of a beacon or
// probe response, or returns nil when the fixed parameters are truncated.
// freqMHz only separates 802.11a from 802.11g: an off-channel beacon is still
// heard in its own band.
func parseBeaconBody(body []byte, freqMHz int) *BSS {
	if len(body) < beaconFixedLen {
		return nil
	}
	capability := binary.LittleEndian.Uint16(body[capabilityOff:])
	bss := ParseBSS(body[beaconFixedLen:], capability, freqMHz)
	return &bss
}

// mac copies the address at off, so the frame keeps no reference to the
// caller's buffer.
func mac(b []byte, off int) net.HardwareAddr {
	a := make(net.HardwareAddr, macLen)
	copy(a, b[off:off+macLen])
	return a
}

// Channel plan reference frequencies (MHz).
const (
	freqChannel14         = 2484 // numbered specially
	channel14             = 14
	freq6Channel2         = 5935 // 6 GHz channel 2, outside the 5950 grid
	channel2              = 2
	freq24Base            = 2407
	freq5Base             = 5000
	freq6Base             = 5950
	freq24Low, freq24High = 2412, 2472
	freq5Low, freq5High   = 5160, 5895
	freq6Low, freq6High   = 5955, 7115
	channelSpacingMHz     = 5
)

// BandAndChannel maps a center frequency in MHz to its band and channel
// number, or BandUnknown and 0 outside the 2.4, 5 and 6 GHz Wi-Fi bands.
func BandAndChannel(freqMHz int) (Band, int) {
	switch {
	case freqMHz == freqChannel14:
		return Band24GHz, channel14
	case freqMHz >= freq24Low && freqMHz <= freq24High:
		return Band24GHz, (freqMHz - freq24Base) / channelSpacingMHz
	case freqMHz >= freq5Low && freqMHz <= freq5High:
		return Band5GHz, (freqMHz - freq5Base) / channelSpacingMHz
	case freqMHz == freq6Channel2:
		return Band6GHz, channel2
	case freqMHz >= freq6Low && freqMHz <= freq6High:
		return Band6GHz, (freqMHz - freq6Base) / channelSpacingMHz
	default:
		return BandUnknown, 0
	}
}
