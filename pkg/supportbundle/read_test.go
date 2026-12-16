// SPDX-License-Identifier: BUSL-1.1

package supportbundle_test

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"errors"
	"strings"
	"testing"

	"github.com/MustardSeedNetworks/foundation/pkg/supportbundle"
)

var roomy = supportbundle.Limits{Entries: 10, EntryBytes: 1 << 20, TotalBytes: 1 << 20}

func readErr(archive []byte, lim supportbundle.Limits) error {
	return supportbundle.Read(bytes.NewReader(archive), lim, func(e supportbundle.Entry) error {
		_, err := new(bytes.Buffer).ReadFrom(e.Body)
		return err
	})
}

// The gzip trailer carries the CRC and length. An archive whose trailer is
// wrong or missing must be refused even though its tar stream is complete,
// or a corrupted backup would restore as if it were good.
func TestReadChecksTheGzipTrailer(t *testing.T) {
	good := buildArchive(t, []tarEntry{reg("config.json", `{"a":1}`)})
	if err := readErr(good, roomy); err != nil {
		t.Fatalf("intact archive: %v", err)
	}

	badCRC := bytes.Clone(good)
	badCRC[len(badCRC)-8] ^= 0xff
	cutTrailer := good[:len(good)-8]
	for name, archive := range map[string][]byte{"bad CRC": badCRC, "trailer cut off": cutTrailer} {
		if err := readErr(archive, roomy); !errors.Is(err, supportbundle.ErrArchive) {
			t.Errorf("%s: err = %v, want ErrArchive", name, err)
		}
	}
}

// Records tar consumes inside Next (PAX headers here) are not members, so
// the member caps never see them; the decompressed-byte cap must.
func TestReadCapsMetadataRecords(t *testing.T) {
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	big := strings.Repeat("x", 512<<10)
	for i := range 4 {
		// Each member is empty and within every member cap; only the PAX
		// records ride along, 2 MiB in all.
		if err := tw.WriteHeader(&tar.Header{
			Name: string(rune('a' + i)), Typeflag: tar.TypeReg, Mode: 0o600, Size: 0,
			PAXRecords: map[string]string{"comment": big},
			Format:     tar.FormatPAX,
		}); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	tight := supportbundle.Limits{Entries: 10, EntryBytes: 16, TotalBytes: 16}
	err := supportbundle.Read(bytes.NewReader(buf.Bytes()), tight, func(supportbundle.Entry) error { return nil })
	if !errors.Is(err, supportbundle.ErrArchive) {
		t.Fatalf("err = %v, want ErrArchive", err)
	}
}
