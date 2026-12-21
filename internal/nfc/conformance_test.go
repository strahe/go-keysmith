package nfc

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"unicode/utf8"
)

// The files are from https://www.unicode.org/Public/<version>/ucd/NormalizationTest.txt.
func TestNFCConformance(t *testing.T) {
	dir := os.Getenv("KEYSMITH_UCD_DIR")
	if dir == "" {
		t.Skip("set KEYSMITH_UCD_DIR to the directory containing <version>/NormalizationTest.txt (absolute path recommended)")
	}
	for _, tc := range []struct {
		version string
		legacy  bool
		sha256  string
	}{
		{"15.0.0", true, "fb9ac8cc154a80cad6caac9897af55a4e75176af6f4e2bb6edc2bf8b1d57f326"},
		{"17.0.0", false, "5019ffd530751a741900c849c0e010332f142a3612234639bd200b82138a87db"},
	} {
		t.Run(tc.version, func(t *testing.T) {
			path := filepath.Join(dir, tc.version, "NormalizationTest.txt")
			data, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			sum := sha256.Sum256(data)
			if got := hex.EncodeToString(sum[:]); got != tc.sha256 {
				t.Fatalf("%s: sha256 %s, want %s", path, got, tc.sha256)
			}
			checkNFCConformance(t, data, tc.legacy)
		})
	}
}

func checkNFCConformance(t *testing.T, data []byte, legacy bool) {
	listed := make([]bool, utf8.MaxRune+1)
	part1 := false
	line := 0
	for raw := range strings.Lines(string(data)) {
		line++
		row, _, _ := strings.Cut(raw, "#")
		row = strings.TrimSpace(row)
		if row == "" {
			continue
		}
		if row[0] == '@' {
			part1 = row == "@Part1"
			continue
		}
		var cols [5]string
		for i := range cols {
			var field string
			field, row, _ = strings.Cut(row, ";")
			var s strings.Builder
			for code := range strings.FieldsSeq(field) {
				n, err := strconv.ParseUint(code, 16, 32)
				if err != nil || !utf8.ValidRune(rune(n)) {
					t.Fatalf("line %d: invalid code point %q", line, code)
				}
				s.WriteRune(rune(n))
			}
			cols[i] = s.String()
		}
		if part1 {
			r, _ := utf8.DecodeRuneInString(cols[0])
			listed[r] = true
		}
		// NFC(c1) = NFC(c2) = NFC(c3) = c2, NFC(c4) = NFC(c5) = c4.
		for i, input := range cols {
			want := cols[1]
			if i >= 3 {
				want = cols[3]
			}
			if got := string(Normalize([]byte(input), legacy)); got != want {
				t.Fatalf("line %d c%d: NFC(%U) = %U, want %U", line, i+1, []rune(input), []rune(got), []rune(want))
			}
		}
	}
	for r := rune(0); r <= utf8.MaxRune; r++ {
		if !utf8.ValidRune(r) || listed[r] {
			continue
		}
		if got := string(Normalize([]byte(string(r)), legacy)); got != string(r) {
			t.Fatalf("NFC(%U) = %U, want unchanged", r, []rune(got))
		}
	}
}
