// SPDX-License-Identifier: BUSL-1.1

// Package dot11 decodes IEEE 802.11 frames and information elements into
// plain data: the radiotap header a monitor interface prepends, the 802.11
// MAC header, and the BSS a beacon or probe response advertises.
//
// The input is untrusted by construction: a monitor interface hands over
// whatever is on the air, and a scan result carries the elements an AP chose
// to send. Every read is bounds-checked, nothing panics on malformed input,
// and a decoded value keeps no reference to the caller's buffer, so a capture
// loop may reuse it.
//
// The package reports what the frame says, not what it means. Classifying a
// BSS's protection as "WPA3" or "Enterprise", or deciding whether a frame's
// dwell channel or its advertised channel is authoritative, is product
// policy and stays with the caller.
package dot11

import (
	"net"
	"slices"
)

// Kind classifies an 802.11 frame by its type and subtype.
type Kind uint8

// Frame kinds. KindOther is the zero value: control and extension frames, and
// management subtypes no caller needs to tell apart.
const (
	KindOther Kind = iota
	KindBeacon
	KindProbeRequest
	KindProbeResponse
	KindAssocRequest
	KindAssocResponse
	KindReassocRequest
	KindReassocResponse
	KindAuth
	KindDeauth
	KindDisassoc
	KindAction
	KindData
)

// String names the frame kind for logs and JSON.
func (k Kind) String() string {
	switch k {
	case KindBeacon:
		return "beacon"
	case KindProbeRequest:
		return "probe-request"
	case KindProbeResponse:
		return "probe-response"
	case KindAssocRequest:
		return "assoc-request"
	case KindAssocResponse:
		return "assoc-response"
	case KindReassocRequest:
		return "reassoc-request"
	case KindReassocResponse:
		return "reassoc-response"
	case KindAuth:
		return "auth"
	case KindDeauth:
		return "deauth"
	case KindDisassoc:
		return "disassoc"
	case KindAction:
		return "action"
	case KindData:
		return "data"
	case KindOther:
		return "other"
	default:
		return "other"
	}
}

// IsManagement reports whether the kind is an 802.11 management frame.
func (k Kind) IsManagement() bool {
	switch k {
	case KindBeacon, KindProbeRequest, KindProbeResponse, KindAssocRequest,
		KindAssocResponse, KindReassocRequest, KindReassocResponse, KindAuth,
		KindDeauth, KindDisassoc, KindAction:
		return true
	case KindData, KindOther:
		return false
	default:
		return false
	}
}

// Standard is the newest 802.11 generation a BSS advertises.
type Standard uint8

// Standard values, oldest to newest. StandardUnknown is the zero value.
const (
	StandardUnknown Standard = iota
	Standard80211a
	Standard80211b
	Standard80211g
	Standard80211n  // Wi-Fi 4, HT
	Standard80211ac // Wi-Fi 5, VHT
	Standard80211ax // Wi-Fi 6 and 6E, HE
	Standard80211be // Wi-Fi 7, EHT
)

// String renders the amendment and its Wi-Fi Alliance generation.
func (s Standard) String() string {
	switch s {
	case Standard80211a:
		return "802.11a"
	case Standard80211b:
		return "802.11b"
	case Standard80211g:
		return "802.11g"
	case Standard80211n:
		return "802.11n (Wi-Fi 4)"
	case Standard80211ac:
		return "802.11ac (Wi-Fi 5)"
	case Standard80211ax:
		return "802.11ax (Wi-Fi 6)"
	case Standard80211be:
		return "802.11be (Wi-Fi 7)"
	case StandardUnknown:
		return "Unknown"
	default:
		return "Unknown"
	}
}

// Band is the frequency band a channel sits in.
type Band uint8

// Band values. BandUnknown is the zero value.
const (
	BandUnknown Band = iota
	Band24GHz
	Band5GHz
	Band6GHz
)

// String renders the band label.
func (b Band) String() string {
	switch b {
	case Band24GHz:
		return "2.4 GHz"
	case Band5GHz:
		return "5 GHz"
	case Band6GHz:
		return "6 GHz"
	case BandUnknown:
		return "Unknown"
	default:
		return "Unknown"
	}
}

// Frame is one decoded 802.11 frame.
type Frame struct {
	Kind Kind

	// The addresses the header carries, nil when the frame has none in that
	// position (an ACK or CTS carries only Receiver). For management frames
	// BSSID is Address 3; for data frames use BSSIDOf and StationOf, which
	// account for the ToDS/FromDS addressing modes.
	Receiver    net.HardwareAddr // Address 1
	Transmitter net.HardwareAddr // Address 2
	BSSID       net.HardwareAddr // Address 3

	ToDS      bool
	FromDS    bool
	Retry     bool
	Protected bool

	// Radio is what the radiotap header measured. Its channel is the one the
	// receiving radio was tuned to, which for a beacon heard off-channel is
	// not the channel the BSS operates on: BSS.Channel is.
	Radio Radio

	// BSS is the advertisement a beacon or probe response carries; nil for
	// every other kind, and for one truncated before its fixed parameters.
	BSS *BSS
}

// Radio is the subset of a radiotap header a receiver reports.
type Radio struct {
	SignalDBm int
	HasSignal bool
	NoiseDBm  int
	HasNoise  bool

	FreqMHz int // 0 when the header carries no channel field
	Band    Band
	Channel int

	// BadFCS is the driver reporting that the frame failed its checksum. The
	// decoder still decodes it; a caller building state from frames should
	// drop it.
	BadFCS bool
}

// BSSIDOf returns the BSSID the frame belongs to, accounting for data-frame
// addressing. It returns nil for a four-address (WDS) frame, which has no
// single BSSID.
func (f *Frame) BSSIDOf() net.HardwareAddr {
	if f.Kind != KindData {
		return f.BSSID
	}
	switch {
	case f.ToDS && !f.FromDS: // station to AP
		return f.Receiver
	case !f.ToDS && f.FromDS: // AP to station
		return f.Transmitter
	case !f.ToDS && !f.FromDS: // IBSS
		return f.BSSID
	default:
		return nil
	}
}

// StationOf returns the non-AP station the frame identifies, or nil. Data
// frames identify one by direction, and (re)association and probe requests
// and responses by which side sent them.
func (f *Frame) StationOf() net.HardwareAddr {
	switch f.Kind {
	case KindData:
		switch {
		case f.ToDS && !f.FromDS:
			return f.Transmitter
		case !f.ToDS && f.FromDS:
			return f.Receiver
		default:
			return nil
		}
	case KindAssocRequest, KindReassocRequest, KindProbeRequest:
		return f.Transmitter
	case KindAssocResponse, KindReassocResponse:
		return f.Receiver
	case KindOther, KindBeacon, KindProbeResponse, KindAuth, KindDeauth,
		KindDisassoc, KindAction:
		return nil
	default:
		return nil
	}
}

// BSS is what a beacon, a probe response or a scan result advertises about a
// basic service set.
type BSS struct {
	SSID   string
	Hidden bool // a zero-length or all-NUL SSID element

	// Channel is the operating channel the AP states: the DS Parameter Set,
	// else the HT Operation primary channel, else the HE 6 GHz Operation
	// primary channel. 0 when the elements state none.
	Channel         int
	ChannelWidthMHz int // 20, 40, 80, 160 or 320; 20 when nothing states wider
	Standard        Standard
	CountryCode     string // 802.11d, "" if absent

	Protection Protection

	RRMEnabled   bool // 802.11k: RM Enabled Capabilities element present
	BTMSupported bool // 802.11v: BSS Transition bit of Extended Capabilities
	FTSupported  bool // 802.11r: Mobility Domain element present
	WPSEnabled   bool // Wi-Fi Protected Setup vendor element present

	// BSS Load (802.11e), present when HasBSSLoad is set.
	HasBSSLoad   bool
	StationCount int
	// ChannelUtilization is the element's raw figure: the share of the
	// beacon interval the AP sensed its channel busy, scaled to 0-255.
	ChannelUtilization uint8
}

// Protection is the link protection a BSS advertises, as decoded facts.
type Protection struct {
	Privacy bool // the Capability Information Privacy bit
	WPA     bool // the pre-RSN vendor WPA element is present
	RSN     bool // an RSN element is present

	// AKMs lists the RSN AKM suites under the IEEE OUI 00-0F-AC, in element
	// order. Empty when the RSN element is absent or truncated before them.
	AKMs []AKM

	PMFRequired bool // 802.11w MFPR
	PMFCapable  bool // 802.11w MFPC
}

// HasAKM reports whether the RSN element lists the suite.
func (p Protection) HasAKM(a AKM) bool {
	return slices.Contains(p.AKMs, a)
}

// AKM is an RSN authentication and key management suite type under the IEEE
// OUI (IEEE 802.11-2020 Table 9-151).
type AKM uint8

// AKM suite types.
const (
	AKM8021X          AKM = 1
	AKMPSK            AKM = 2
	AKMFT8021X        AKM = 3
	AKMFTPSK          AKM = 4
	AKM8021XSHA256    AKM = 5
	AKMPSKSHA256      AKM = 6
	AKMSAE            AKM = 8
	AKMFTSAE          AKM = 9
	AKM8021XSuiteB    AKM = 11
	AKM8021XSuiteB192 AKM = 12
	AKMFT8021XSHA384  AKM = 13
	AKMOWE            AKM = 18
	AKMSAEExt         AKM = 24
	AKMFTSAEExt       AKM = 25
)
