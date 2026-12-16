// SPDX-License-Identifier: BUSL-1.1

package dot11

import (
	"bytes"
	"encoding/binary"
	"math"
	"slices"
	"testing"
)

const (
	freq24Chan6  = 2437
	freq5Chan36  = 5180
	freq6Chan37  = 6135
	vhtCCFS0Ch42 = 42
	vhtCCFS1Ch50 = 50
)

func ie(id byte, body ...byte) []byte { return append([]byte{id, u8(len(body))}, body...) }

// u8 is a fixture length; every fixture is far below an element's 255-octet
// limit, so exceeding it is a bug in the test.
func u8(n int) byte {
	if n < 0 || n > math.MaxUint8 {
		panic("fixture longer than an element can carry")
	}
	return byte(n)
}

func ies(elements ...[]byte) []byte { return bytes.Join(elements, nil) }

func ext(extID byte, body ...byte) []byte {
	return ie(ieElementExtension, append([]byte{extID}, body...)...)
}

// rsnIE builds an RSN element with CCMP group and pairwise ciphers, the given
// AKM suites under the IEEE OUI, and the RSN capabilities word.
func rsnIE(caps uint16, akms ...AKM) []byte {
	body := []byte{0x01, 0x00, 0x00, 0x0f, 0xac, 0x04, 0x01, 0x00, 0x00, 0x0f, 0xac, 0x04}
	body = append(body, u8(len(akms)), 0)
	for _, a := range akms {
		body = append(body, 0x00, 0x0f, 0xac, byte(a))
	}
	return ie(ieRSN, binary.LittleEndian.AppendUint16(body, caps)...)
}

func htCapIE() []byte   { return ie(ieHTCapabilities, make([]byte, 26)...) }
func ratesOFDM() []byte { return ie(ieSupportedRates, 0x8c, 0x12, 0x98, 0x24) }

// htOp is an HT Operation element on primary channel ch with the given HT
// Operation Information octet 1.
func htOp(ch, info byte) []byte {
	return ie(ieHTOperation, append([]byte{ch, info}, make([]byte, 20)...)...)
}

func vhtOp(code, ccfs0, ccfs1 byte) []byte {
	return ie(ieVHTOperation, code, ccfs0, ccfs1, 0xfc, 0xff)
}

// heOp is an HE Operation element with the given 24-bit parameters followed
// by the optional fields.
func heOp(params uint32, optional ...byte) []byte {
	body := append(binary.LittleEndian.AppendUint32(nil, params)[:3], 0x01, 0xfc, 0xff)
	return ext(extHEOperation, append(body, optional...)...)
}

func ehtOp(control byte) []byte {
	return ext(extEHTOperation, ehtInfoPresentBit, 0x11, 0x11, 0x11, 0x11, control, 0x2a, 0x00)
}

func TestParseBSSOperatingWidth(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name     string
		freq     int
		elements [][]byte
		standard Standard
		width    int
	}{
		{"Wi-Fi 6 on 2.4 GHz states 20 MHz", freq24Chan6,
			[][]byte{htCapIE(), htOp(6, 0), ext(extHECapabilities, make([]byte, 20)...), heOp(0)},
			Standard80211ax, width20MHz},
		{"HT capability alone is 20 MHz", freq24Chan6, [][]byte{htCapIE()}, Standard80211n, width20MHz},
		{"HT secondary above, 40 allowed", freq5Chan36,
			[][]byte{htCapIE(), htOp(36, htSecondaryAbove|htAnyWidthBit)}, Standard80211n, width40MHz},
		{"HT secondary below, 40 allowed", freq5Chan36,
			[][]byte{htOp(40, htSecondaryBelow|htAnyWidthBit)}, Standard80211n, width40MHz},
		{"HT secondary named, 20 only", freq24Chan6, [][]byte{htOp(6, htSecondaryAbove)}, Standard80211n, width20MHz},
		{"VHT 80 MHz", freq5Chan36,
			[][]byte{htOp(36, htSecondaryAbove|htAnyWidthBit), vhtOp(vhtWidth80Plus, vhtCCFS0Ch42, 0)},
			Standard80211ac, width80MHz},
		{"VHT 160 MHz via CCFS1", freq5Chan36,
			[][]byte{vhtOp(vhtWidth80Plus, vhtCCFS0Ch42, vhtCCFS1Ch50)}, Standard80211ac, width160MHz},
		{"VHT deprecated 160 code", freq5Chan36, [][]byte{vhtOp(vhtWidth160Old, vhtCCFS1Ch50, 0)}, Standard80211ac, width160MHz},
		{"VHT deprecated 80+80 code", freq5Chan36, [][]byte{vhtOp(vhtWidth8080Old, vhtCCFS1Ch50, 0)}, Standard80211ac, width160MHz},
		{"VHT code 0 defers to HT 40", freq5Chan36,
			[][]byte{htOp(36, htSecondaryAbove|htAnyWidthBit), vhtOp(0, 0, 0)}, Standard80211ac, width40MHz},
		{"VHT operation too short", freq5Chan36, [][]byte{ie(ieVHTOperation, 1)}, Standard80211ac, width20MHz},
		{"HE carrying VHT Operation Information", freq5Chan36,
			[][]byte{heOp(1<<heVHTInfoBit, vhtWidth80Plus, vhtCCFS0Ch42, 0)}, Standard80211ax, width80MHz},
		{"HE VHT information truncated", freq5Chan36,
			[][]byte{heOp(1<<heVHTInfoBit, vhtWidth80Plus)}, Standard80211ax, width20MHz},
		{"HE 6 GHz information 160 MHz", freq6Chan37,
			[][]byte{heOp(1<<he6GHzInfoBit, 37, 3, 39, 47, 0x01)}, Standard80211ax, width160MHz},
		{"HE 6 GHz information after co-hosted indicator", freq6Chan37,
			[][]byte{heOp(1<<heCoHostedBit|1<<he6GHzInfoBit, 0x02, 37, 2, 39, 0, 0x01)}, Standard80211ax, width80MHz},
		{"HE fixed part truncated", freq6Chan37, [][]byte{ext(extHEOperation, 0, 0)}, Standard80211ax, width20MHz},
		{"EHT 320 MHz", freq6Chan37,
			[][]byte{heOp(1<<he6GHzInfoBit, 37, 3, 39, 47, 0x01), ehtOp(4)}, Standard80211be, width320MHz},
		{"EHT capability alone", freq6Chan37, [][]byte{ext(extEHTCapabilities, 0)}, Standard80211be, width20MHz},
		{"EHT without Operation Information", freq6Chan37,
			[][]byte{ext(extEHTOperation, 0x00, 0x11, 0x11, 0x11, 0x11)}, Standard80211be, width20MHz},
		{"EHT reserved width code", freq6Chan37, [][]byte{ehtOp(7)}, Standard80211be, width20MHz},
		{"legacy 802.11g", freq24Chan6, [][]byte{ratesOFDM()}, Standard80211g, width20MHz},
		{"legacy 802.11b", freq24Chan6, [][]byte{ie(ieSupportedRates, 0x82, 0x84, 0x8b, 0x96)}, Standard80211b, width20MHz},
		{"legacy 802.11a on 5 GHz", freq5Chan36, nil, Standard80211a, width20MHz},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			bss := ParseBSS(ies(tt.elements...), 0, tt.freq)
			if bss.Standard != tt.standard || bss.ChannelWidthMHz != tt.width {
				t.Errorf("standard/width = %v/%d, want %v/%d", bss.Standard, bss.ChannelWidthMHz, tt.standard, tt.width)
			}
		})
	}
}

func TestParseBSSFields(t *testing.T) {
	t.Parallel()
	const extCapsBTM = 0x08 // octet 2 bit 3 = bit 19
	elements := ies(
		ie(ieSSID, []byte("corp")...),
		ie(ieCountry, 'U', 'S', ' '),
		ie(ieBSSLoad, 0x07, 0x00, 0xa8, 0x00, 0x00),
		rsnIE(1<<mfprBit|1<<mfpcBit, AKMSAE),
		ie(ieMobilityDomain, 0x01, 0x02, 0x00),
		ie(ieRMEnabledCaps, 0x73, 0x00, 0x00, 0x00, 0x00),
		ie(ieExtendedCaps, 0x00, 0x00, extCapsBTM),
		ie(ieVendorSpecific, 0x00, 0x50, 0xf2, wpsVendorType, 0x10),
	)
	bss := ParseBSS(elements, capabilityPrivacy, freq5Chan36)

	if bss.SSID != "corp" || bss.Hidden {
		t.Errorf("SSID = %q hidden=%v, want corp visible", bss.SSID, bss.Hidden)
	}
	if bss.CountryCode != "US" {
		t.Errorf("CountryCode = %q, want US", bss.CountryCode)
	}
	if !bss.HasBSSLoad || bss.StationCount != 7 || bss.ChannelUtilization != 0xa8 {
		t.Errorf("BSS Load = %v/%d/%d, want true/7/168", bss.HasBSSLoad, bss.StationCount, bss.ChannelUtilization)
	}
	p := bss.Protection
	if !p.Privacy || !p.RSN || p.WPA || !p.HasAKM(AKMSAE) || p.HasAKM(AKMPSK) || !p.PMFRequired || !p.PMFCapable {
		t.Errorf("protection = %+v, want privacy, RSN SAE, PMF required", p)
	}
	if !bss.FTSupported || !bss.RRMEnabled || !bss.BTMSupported || !bss.WPSEnabled {
		t.Errorf("FT/RRM/BTM/WPS = %v/%v/%v/%v, want all true",
			bss.FTSupported, bss.RRMEnabled, bss.BTMSupported, bss.WPSEnabled)
	}
	if bss.Channel != 0 {
		t.Errorf("Channel = %d, want 0: no element states one and the frequency is not used", bss.Channel)
	}
}

func TestParseBSSChannel(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name     string
		elements [][]byte
		want     int
	}{
		{"DS Parameter Set wins", [][]byte{htOp(11, 0), ie(ieDSParameterSet, 6)}, 6},
		{"HT Operation primary channel", [][]byte{htOp(11, 0)}, 11},
		{"first HT Operation wins", [][]byte{htOp(11, 0), htOp(1, 0)}, 11},
		{"HE 6 GHz primary channel", [][]byte{heOp(1<<he6GHzInfoBit, 37, 3, 39, 47, 0x01)}, 37},
		{"HE 6 GHz after VHT and co-hosted", [][]byte{
			heOp(1<<heVHTInfoBit|1<<heCoHostedBit|1<<he6GHzInfoBit, 1, 42, 0, 0x02, 53, 0, 55, 0, 1),
		}, 53},
		{"HE without 6 GHz information", [][]byte{heOp(0)}, 0},
		{"HE 6 GHz bit set but field missing", [][]byte{heOp(1 << he6GHzInfoBit)}, 0},
		{"empty DS Parameter Set", [][]byte{ie(ieDSParameterSet)}, 0},
		{"none", nil, 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := ParseBSS(ies(tt.elements...), 0, 0).Channel; got != tt.want {
				t.Errorf("Channel = %d, want %d", got, tt.want)
			}
		})
	}
}

func TestParseBSSProtection(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name       string
		capability uint16
		elements   [][]byte
		want       Protection
	}{
		{"open", 0, nil, Protection{}},
		{"privacy only", capabilityPrivacy, nil, Protection{Privacy: true}},
		{"WPA vendor element", capabilityPrivacy,
			[][]byte{ie(ieVendorSpecific, 0x00, 0x50, 0xf2, wpaVendorType, 0x01, 0x00)},
			Protection{Privacy: true, WPA: true}},
		{"other vendor OUI ignored", 0, [][]byte{ie(ieVendorSpecific, 0x00, 0x10, 0x18, 0x01)}, Protection{}},
		{"short vendor element ignored", 0, [][]byte{ie(ieVendorSpecific, 0x00, 0x50)}, Protection{}},
		{"transition SAE+PSK", capabilityPrivacy, [][]byte{rsnIE(1<<mfpcBit, AKMPSK, AKMSAE)},
			Protection{Privacy: true, RSN: true, AKMs: []AKM{AKMPSK, AKMSAE}, PMFCapable: true}},
		{"enterprise SHA256", capabilityPrivacy, [][]byte{rsnIE(0, AKM8021XSHA256)},
			Protection{Privacy: true, RSN: true, AKMs: []AKM{AKM8021XSHA256}}},
		{"OWE", capabilityPrivacy, [][]byte{rsnIE(1<<mfprBit|1<<mfpcBit, AKMOWE)},
			Protection{Privacy: true, RSN: true, AKMs: []AKM{AKMOWE}, PMFRequired: true, PMFCapable: true}},
		{"vendor-OUI AKM skipped", 0, [][]byte{ie(ieRSN,
			0x01, 0x00, 0x00, 0x0f, 0xac, 0x04, 0x00, 0x00, 0x01, 0x00, 0x00, 0x50, 0xf2, byte(AKMSAE))},
			Protection{RSN: true}},
		{"RSN without pairwise count", 0, [][]byte{ie(ieRSN, 0x01, 0x00, 0x00, 0x0f, 0xac, 0x04)}, Protection{RSN: true}},
		{"RSN pairwise count 0xFFFF", 0, [][]byte{ie(ieRSN,
			0x01, 0x00, 0x00, 0x0f, 0xac, 0x04, 0xff, 0xff, 0x00, 0x0f, 0xac, 0x04)}, Protection{RSN: true}},
		{"RSN AKM count 0xFFFF keeps listed suites", 0, [][]byte{ie(ieRSN,
			0x01, 0x00, 0x00, 0x0f, 0xac, 0x04, 0x00, 0x00, 0xff, 0xff, 0x00, 0x0f, 0xac, byte(AKMPSK), 0x00)},
			Protection{RSN: true, AKMs: []AKM{AKMPSK}}},
		{"RSN without capabilities", 0, [][]byte{ie(ieRSN,
			0x01, 0x00, 0x00, 0x0f, 0xac, 0x04, 0x00, 0x00, 0x01, 0x00, 0x00, 0x0f, 0xac, byte(AKMPSK))},
			Protection{RSN: true, AKMs: []AKM{AKMPSK}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got := ParseBSS(ies(tt.elements...), tt.capability, 0).Protection
			if got.Privacy != tt.want.Privacy || got.WPA != tt.want.WPA || got.RSN != tt.want.RSN ||
				!slices.Equal(got.AKMs, tt.want.AKMs) ||
				got.PMFRequired != tt.want.PMFRequired || got.PMFCapable != tt.want.PMFCapable {
				t.Errorf("Protection = %+v, want %+v", got, tt.want)
			}
		})
	}
}

func TestParseBSSSSID(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name     string
		elements [][]byte
		ssid     string
		hidden   bool
	}{
		{"named", [][]byte{ie(ieSSID, 'l', 'a', 'b')}, "lab", false},
		{"zero length is hidden", [][]byte{ie(ieSSID)}, "", true},
		{"NUL padded is hidden", [][]byte{ie(ieSSID, 0, 0, 0)}, "", true},
		{"absent", nil, "", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			bss := ParseBSS(ies(tt.elements...), 0, 0)
			if bss.SSID != tt.ssid || bss.Hidden != tt.hidden {
				t.Errorf("SSID/hidden = %q/%v, want %q/%v", bss.SSID, bss.Hidden, tt.ssid, tt.hidden)
			}
		})
	}
}

func TestParseBSSShortElementsIgnored(t *testing.T) {
	t.Parallel()
	bss := ParseBSS(ies(
		ie(ieCountry, 'U'),
		ie(ieBSSLoad, 0x07, 0x00, 0xa8), // shorter than the element's fixed 5 octets
		ie(ieExtendedCaps, 0x00, 0x00),
		ie(ieHTOperation, 6),
		ext(extEHTOperation, 0x01, 0, 0, 0, 0), // Operation Information flagged but missing
	), 0, 0)
	if bss.CountryCode != "" || bss.HasBSSLoad || bss.BTMSupported || bss.ChannelWidthMHz != width20MHz {
		t.Errorf("BSS = %+v, want short elements to state nothing", bss)
	}
	if bss.Channel != 6 {
		t.Errorf("Channel = %d, want 6 from the HT Operation primary channel", bss.Channel)
	}
}

func TestParseBSSTruncatedKeepsEarlierElements(t *testing.T) {
	t.Parallel()
	elements := ies(ie(ieSSID, []byte("lab")...), ie(ieCountry, 'D', 'E', ' '))
	elements = append(elements, ieRSN, 40, 0x01) // claims 40 octets, carries 1
	bss := ParseBSS(elements, 0, 0)
	if bss.SSID != "lab" || bss.CountryCode != "DE" || bss.Protection.RSN {
		t.Errorf("BSS = %+v, want lab/DE and the truncated RSN element unread", bss)
	}
}

func TestParseElementsExtension(t *testing.T) {
	t.Parallel()
	got := parseElements(ies(ie(ieElementExtension), ext(extHECapabilities, 1, 2)))
	if len(got) != 2 {
		t.Fatalf("elements = %d, want 2", len(got))
	}
	if got[0].extID != 0 || len(got[0].body) != 0 {
		t.Errorf("empty extension element = %+v, want no extension ID", got[0])
	}
	if got[1].extID != extHECapabilities || !bytes.Equal(got[1].body, []byte{1, 2}) {
		t.Errorf("extension element = %+v, want ID 35 body 01 02", got[1])
	}
}

func FuzzParseBSS(f *testing.F) {
	f.Add(ies(htCapIE(), htOp(6, 0x07), heOp(1<<he6GHzInfoBit|1<<heVHTInfoBit|1<<heCoHostedBit, 1, 2, 3, 4, 5)), uint16(0), freq24Chan6)
	f.Add(ies(ehtOp(4), rsnIE(0xffff, AKMSAE, AKMOWE)), uint16(capabilityPrivacy), freq6Chan37)
	f.Add([]byte{ieRSN, 8, 1, 0, 0, 0x0f, 0xac, 4, 0xff, 0xff}, uint16(0), 0)
	f.Fuzz(func(t *testing.T, data []byte, capability uint16, freq int) {
		bss := ParseBSS(data, capability, freq)
		if bss.ChannelWidthMHz < width20MHz || bss.ChannelWidthMHz > width320MHz {
			t.Fatalf("width %d outside 20-320 MHz", bss.ChannelWidthMHz)
		}
		if len(bss.Protection.AKMs) > len(data)/suiteLen {
			t.Fatalf("%d AKMs from %d octets", len(bss.Protection.AKMs), len(data))
		}
	})
}
