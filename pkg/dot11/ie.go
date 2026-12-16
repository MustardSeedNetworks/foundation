// SPDX-License-Identifier: BUSL-1.1

package dot11

import "encoding/binary"

// Element IDs (IEEE 802.11-2020 Table 9-92). Only the decoded ones are named.
const (
	ieSSID             = 0
	ieSupportedRates   = 1
	ieDSParameterSet   = 3
	ieCountry          = 7
	ieBSSLoad          = 11
	ieHTCapabilities   = 45
	ieRSN              = 48
	ieExtSupportRates  = 50
	ieMobilityDomain   = 54
	ieHTOperation      = 61
	ieRMEnabledCaps    = 70
	ieExtendedCaps     = 127
	ieVHTCapabilities  = 191
	ieVHTOperation     = 192
	ieVendorSpecific   = 221
	ieElementExtension = 255 // the Element ID Extension is the first body octet
)

// Element ID Extensions for the HE and EHT PHYs.
const (
	extHECapabilities  = 35
	extHEOperation     = 36
	extEHTOperation    = 106
	extEHTCapabilities = 108
)

// Capability Information bits.
const capabilityPrivacy = 0x0010

// Field sizes, offsets and bit positions.
const (
	ieHeaderLen      = 2
	countryCodeLen   = 2
	bssLoadLen       = 5 // station count(2) + channel utilization(1) + admission capacity(2)
	rsnVersionLen    = 2
	suiteLen         = 4 // OUI(3) + type(1)
	countFieldLen    = 2
	rsnCapsLen       = 2
	suiteTypeOff     = 3
	mfprBit          = 6
	mfpcBit          = 7
	btmBit           = 19 // Extended Capabilities: BSS Transition
	bitsPerByte      = 8
	rateBasicMask    = 0x7f
	maxDSSSRateUnits = 22 // 11 Mbps in 500 kb/s units; anything above is OFDM
	wpaVendorType    = 1
	wpsVendorType    = 4
)

// Suite OUIs: 00-0F-AC is IEEE's, used by RSN; 00-50-F2 is Microsoft's, used
// by the pre-RSN WPA element and by WPS.
var (
	ouiIEEE      = [3]byte{0x00, 0x0f, 0xac}
	ouiMicrosoft = [3]byte{0x00, 0x50, 0xf2}
)

// Operating widths in MHz.
const (
	width20MHz  = 20
	width40MHz  = 40
	width80MHz  = 80
	width160MHz = 160
	width320MHz = 320
)

// Operation element layouts (IEEE 802.11-2020 9.4.2.56, 9.4.2.158, 9.4.2.249;
// 802.11be 9.4.2.311).
const (
	htOpMinLen        = 2    // primary channel(1) + HT Operation Information octet 1
	htSecondaryMask   = 0x03 // secondary channel offset
	htSecondaryAbove  = 1
	htSecondaryBelow  = 3
	htAnyWidthBit     = 0x04 // STA Channel Width: 40 MHz allowed
	vhtOpInfoLen      = 3    // channel width(1) + CCFS0(1) + CCFS1(1)
	vhtWidth80Plus    = 1    // 80 MHz, or 160 or 80+80 when CCFS1 is set
	vhtWidth160Old    = 2    // deprecated 160 MHz encoding
	vhtWidth8080Old   = 3    // deprecated 80+80 MHz encoding
	heOpFixedLen      = 6    // parameters(3) + BSS color(1) + basic HE-MCS(2)
	heVHTInfoBit      = 14
	heCoHostedBit     = 15
	he6GHzInfoBit     = 17
	he6GHzControlOff  = 1 // primary channel(1) precedes the control octet
	he6GHzWidthMask   = 0x03
	ehtOpFixedLen     = 5 // parameters(1) + basic EHT-MCS and NSS set(4)
	ehtInfoPresentBit = 0x01
	ehtWidthMask      = 0x07
)

// element is one information element. extID is meaningful only when id is
// ieElementExtension, in which case body excludes it.
type element struct {
	id    byte
	extID byte
	body  []byte
}

// parseElements walks an ID/length/body list. A truncated trailing element
// ends the walk and the elements before it are kept: a frame cut short still
// describes a real AP.
func parseElements(b []byte) []element {
	var out []element
	for len(b) >= ieHeaderLen {
		id, n := b[0], int(b[1])
		if len(b) < ieHeaderLen+n {
			break
		}
		e := element{id: id, body: b[ieHeaderLen : ieHeaderLen+n]}
		if id == ieElementExtension && n >= 1 {
			e.extID = e.body[0]
			e.body = e.body[1:]
		}
		out = append(out, e)
		b = b[ieHeaderLen+n:]
	}
	return out
}

// ParseBSS decodes the information elements of a beacon, probe response or
// scan result (NL80211_BSS_INFORMATION_ELEMENTS, a Native Wifi IE blob).
// capability is the Capability Information field. freqMHz is the operating
// frequency when known, else 0; it only tells 802.11a from 802.11g, and is
// not used to fill BSS.Channel.
func ParseBSS(ies []byte, capability uint16, freqMHz int) BSS {
	bss := BSS{Protection: Protection{Privacy: capability&capabilityPrivacy != 0}}
	var phy phyPresence
	var htPrimary, he6Primary int
	for _, e := range parseElements(ies) {
		applyElement(&bss, e)
		phy.mark(e)
		switch {
		case e.id == ieHTOperation && len(e.body) >= 1 && htPrimary == 0:
			htPrimary = int(e.body[0])
		case e.id == ieElementExtension && e.extID == extHEOperation && he6Primary == 0:
			he6Primary = he6GHzPrimaryChannel(e.body)
		}
	}
	if bss.Channel == 0 {
		bss.Channel = htPrimary
	}
	if bss.Channel == 0 {
		bss.Channel = he6Primary
	}
	band, _ := BandAndChannel(freqMHz)
	phy.finalize(&bss, band)
	return bss
}

// applyElement folds an identity, protection or capability element into bss.
func applyElement(bss *BSS, e element) {
	switch e.id {
	case ieSSID:
		if allZero(e.body) {
			bss.Hidden = true
		} else {
			bss.SSID = string(e.body)
		}
	case ieDSParameterSet:
		if len(e.body) >= 1 {
			bss.Channel = int(e.body[0])
		}
	case ieCountry:
		if len(e.body) >= countryCodeLen {
			bss.CountryCode = string(e.body[:countryCodeLen])
		}
	case ieBSSLoad:
		if len(e.body) >= bssLoadLen {
			bss.HasBSSLoad = true
			bss.StationCount = int(binary.LittleEndian.Uint16(e.body))
			bss.ChannelUtilization = e.body[countFieldLen]
		}
	case ieRSN:
		parseRSN(&bss.Protection, e.body)
	case ieMobilityDomain:
		bss.FTSupported = true
	case ieRMEnabledCaps:
		bss.RRMEnabled = true
	case ieExtendedCaps:
		bss.BTMSupported = bitSet(e.body, btmBit)
	case ieVendorSpecific:
		if len(e.body) >= suiteLen && [3]byte(e.body[:3]) == ouiMicrosoft {
			switch e.body[suiteTypeOff] {
			case wpaVendorType:
				bss.Protection.WPA = true
			case wpsVendorType:
				bss.WPSEnabled = true
			}
		}
	}
}

// parseRSN reads the AKM suites and the PMF bits of an RSN element: version(2)
// | group cipher(4) | pairwise count(2) + suites | AKM count(2) + suites |
// RSN capabilities(2) | optional fields. Counts are attacker-controlled, so
// every step is checked against the body before it is read.
func parseRSN(p *Protection, body []byte) {
	p.RSN = true
	off := rsnVersionLen + suiteLen
	if len(body) < off+countFieldLen {
		return
	}
	pairwise := int(binary.LittleEndian.Uint16(body[off:]))
	off += countFieldLen + suiteLen*pairwise
	if len(body) < off+countFieldLen {
		return
	}
	akms := int(binary.LittleEndian.Uint16(body[off:]))
	off += countFieldLen
	for range akms {
		if len(body) < off+suiteLen {
			return
		}
		if [3]byte(body[off:off+3]) == ouiIEEE {
			p.AKMs = append(p.AKMs, AKM(body[off+suiteTypeOff]))
		}
		off += suiteLen
	}
	if len(body) >= off+rsnCapsLen {
		caps := binary.LittleEndian.Uint16(body[off:])
		p.PMFRequired = caps&(1<<mfprBit) != 0
		p.PMFCapable = caps&(1<<mfpcBit) != 0
	}
}

// phyPresence collects which PHY generations a BSS advertised, so the newest
// is chosen once every element has been seen, and the widest operating width
// an Operation element states.
type phyPresence struct {
	ht, vht, he, eht bool
	ofdmRate         bool
	opWidth          int
}

func (p *phyPresence) mark(e element) {
	switch e.id {
	case ieSupportedRates, ieExtSupportRates:
		p.ofdmRate = p.ofdmRate || hasOFDMRate(e.body)
	case ieHTCapabilities:
		p.ht = true
	case ieHTOperation:
		p.ht = true
		p.opWidth = max(p.opWidth, htOperationWidth(e.body))
	case ieVHTCapabilities:
		p.vht = true
	case ieVHTOperation:
		p.vht = true
		p.opWidth = max(p.opWidth, vhtOperationWidth(e.body))
	case ieElementExtension:
		switch e.extID {
		case extHECapabilities:
			p.he = true
		case extHEOperation:
			p.he = true
			p.opWidth = max(p.opWidth, heOperationWidth(e.body))
		case extEHTCapabilities:
			p.eht = true
		case extEHTOperation:
			p.eht = true
			p.opWidth = max(p.opWidth, ehtOperationWidth(e.body))
		}
	}
}

// finalize sets the standard, newest generation first, and the width. A
// generation's capability is not its operating width (a Wi-Fi 6 AP on 2.4 GHz
// runs 20 MHz), so the width comes only from what an Operation element states,
// and is 20 MHz, the primary channel every BSS occupies, when none states
// wider.
func (p phyPresence) finalize(bss *BSS, band Band) {
	switch {
	case p.eht:
		bss.Standard = Standard80211be
	case p.he:
		bss.Standard = Standard80211ax
	case p.vht:
		bss.Standard = Standard80211ac
	case p.ht:
		bss.Standard = Standard80211n
	case band == Band5GHz:
		bss.Standard = Standard80211a
	case p.ofdmRate:
		bss.Standard = Standard80211g
	default:
		bss.Standard = Standard80211b
	}
	bss.ChannelWidthMHz = max(width20MHz, p.opWidth)
}

// htOperationWidth is 40 when the HT Operation element names a secondary
// channel and allows a 40 MHz STA channel width, else 20.
func htOperationWidth(body []byte) int {
	if len(body) < htOpMinLen {
		return 0
	}
	info := body[1]
	secondary := info & htSecondaryMask
	if (secondary == htSecondaryAbove || secondary == htSecondaryBelow) && info&htAnyWidthBit != 0 {
		return width40MHz
	}
	return width20MHz
}

func vhtOperationWidth(body []byte) int {
	if len(body) < vhtOpInfoLen {
		return 0
	}
	return vhtChannelWidth(body[0], body[2])
}

// vhtChannelWidth decodes a VHT Operation Information width. Code 0 defers to
// the HT Operation element. With code 1 a non-zero CCFS1 means 160 or 80+80
// MHz (IEEE 802.11-2020 Table 9-274); both occupy 160 MHz of spectrum.
func vhtChannelWidth(code, ccfs1 byte) int {
	switch code {
	case vhtWidth80Plus:
		if ccfs1 != 0 {
			return width160MHz
		}
		return width80MHz
	case vhtWidth160Old, vhtWidth8080Old:
		return width160MHz
	default:
		return 0
	}
}

// heOptionalOffset returns the HE Operation parameters and the offset of the
// 6 GHz Operation Information within body, or ok=false when the element is
// too short for its fixed part.
func heOptionalOffset(body []byte) (params uint32, sixGHz int, ok bool) {
	if len(body) < heOpFixedLen {
		return 0, 0, false
	}
	params = uint32(body[0]) | uint32(body[1])<<bitsPerByte | uint32(body[2])<<(2*bitsPerByte)
	off := heOpFixedLen
	if params&(1<<heVHTInfoBit) != 0 {
		off += vhtOpInfoLen
	}
	if params&(1<<heCoHostedBit) != 0 {
		off++
	}
	return params, off, true
}

// heOperationWidth reads the width from the HE Operation element's optional
// fields: the VHT Operation Information a 5 GHz HE AP may carry, and the
// 6 GHz Operation Information a 6 GHz AP carries instead of HT and VHT
// Operation elements.
func heOperationWidth(body []byte) int {
	params, sixGHz, ok := heOptionalOffset(body)
	if !ok {
		return 0
	}
	width := 0
	if params&(1<<heVHTInfoBit) != 0 {
		if len(body) < heOpFixedLen+vhtOpInfoLen {
			return 0
		}
		width = vhtChannelWidth(body[heOpFixedLen], body[heOpFixedLen+2])
	}
	if params&(1<<he6GHzInfoBit) != 0 && len(body) > sixGHz+he6GHzControlOff {
		width = max(width, widthForCode(body[sixGHz+he6GHzControlOff]&he6GHzWidthMask))
	}
	return width
}

// he6GHzPrimaryChannel reads the primary channel of the HE Operation
// element's 6 GHz Operation Information, or 0 when it is absent.
func he6GHzPrimaryChannel(body []byte) int {
	params, sixGHz, ok := heOptionalOffset(body)
	if !ok || params&(1<<he6GHzInfoBit) == 0 || len(body) <= sixGHz {
		return 0
	}
	return int(body[sixGHz])
}

// ehtOperationWidth reads the EHT Operation Information control field, the
// only place a BSS can state 320 MHz.
func ehtOperationWidth(body []byte) int {
	if len(body) <= ehtOpFixedLen || body[0]&ehtInfoPresentBit == 0 {
		return 0
	}
	return widthForCode(body[ehtOpFixedLen] & ehtWidthMask)
}

// widthForCode maps the width code shared by the HE 6 GHz and EHT Operation
// Information fields, which count 20, 40, 80, 160 and 320 MHz from 0. A
// reserved code states nothing.
func widthForCode(code byte) int {
	switch code {
	case 0:
		return width20MHz
	case 1:
		return width40MHz
	case 2:
		return width80MHz
	case 3:
		return width160MHz
	case 4:
		return width320MHz
	default:
		return 0
	}
}

func bitSet(body []byte, bit int) bool {
	i := bit / bitsPerByte
	return len(body) > i && body[i]&(1<<(bit%bitsPerByte)) != 0
}

// hasOFDMRate reports whether a (extended) supported-rates element lists a
// rate above 11 Mb/s, which no DSSS-only 802.11b BSS can.
func hasOFDMRate(body []byte) bool {
	for _, r := range body {
		if r&rateBasicMask > maxDSSSRateUnits {
			return true
		}
	}
	return false
}

func allZero(b []byte) bool {
	for _, c := range b {
		if c != 0 {
			return false
		}
	}
	return true
}
