// Package nfc normalizes UTF-8 using Unicode 17 or legacy Unicode 15 data.
package nfc

import (
	"bytes"
	"slices"
	"unicode/utf8"
)

//go:generate go run generate.go

type nfcProperty struct {
	decomposition string
	class         uint8
	legacyRun     int8 // positive adds non-starters, otherwise reset to -legacyRun
	post15        bool
}

const (
	hangulStart = 0xac00
	jamoL       = 0x1100
	jamoV       = 0x1161
	jamoT       = 0x11a7
	nLeading    = 19
	nVowels     = 21
	nTrailing   = 28
	hangulEnd   = hangulStart + nLeading*nVowels*nTrailing
)

// LegacyAllowed reports whether input meets the 30 non-starter limit of x/text NFC 15.
func LegacyAllowed(input []byte) bool {
	count := 0
	for len(input) != 0 {
		r, n := utf8.DecodeRune(input)
		input = input[n:]
		run := nfcTable[r].legacyRun
		if r >= hangulStart && r < hangulEnd {
			run = -1 // LV
			if (r-hangulStart)%nTrailing != 0 {
				run = -2 // LVT
			}
		}
		if run > 0 {
			count += int(run)
			if count > 30 {
				return false
			}
		} else {
			count = -int(run)
		}
	}
	return true
}

type nfcRune struct {
	r     rune
	class uint8
}

// Normalize implements UAX #15 with fixed Unicode 17 data. In legacy mode,
// code points introduced after Unicode 15.0 behave as unassigned characters.
// The caller validates UTF-8 and owns the result.
func Normalize(input []byte, legacy bool) []byte {
	if bytes.IndexFunc(input, func(r rune) bool { return r >= utf8.RuneSelf }) < 0 {
		return bytes.Clone(input)
	}

	// Size the buffer up front so growth cannot leave password copies behind.
	size := 0
	for src := input; len(src) > 0; {
		r, n := utf8.DecodeRune(src)
		src = src[n:]
		p := nfcTable[r]
		if p.decomposition != "" && (!legacy || !p.post15) {
			size += utf8.RuneCountInString(p.decomposition)
		} else {
			size++
		}
	}
	chars := make([]nfcRune, 0, size)
	for len(input) != 0 {
		r, n := utf8.DecodeRune(input)
		input = input[n:]
		p := nfcTable[r]
		if legacy && p.post15 {
			p = nfcProperty{}
		}
		if p.decomposition == "" {
			chars = append(chars, nfcRune{r, p.class})
			continue
		}
		for _, d := range p.decomposition {
			chars = append(chars, nfcRune{d, nfcTable[d].class})
		}
	}
	defer clear(chars)

	// Order non-starters stably within each run, including a leading run.
	for i := 0; i < len(chars); {
		if chars[i].class == 0 {
			i++
			continue
		}
		first := i
		for i < len(chars) && chars[i].class != 0 {
			i++
		}
		slices.SortStableFunc(chars[first:i], func(a, b nfcRune) int {
			return int(a.class) - int(b.class)
		})
	}

	out := make([]byte, 0, len(chars)*utf8.UTFMax)
	for _, c := range composeNFC(chars, legacy) {
		out = utf8.AppendRune(out, c.r)
	}
	return out
}

func composeNFC(chars []nfcRune, legacy bool) []nfcRune {
	out := chars[:0]
	starter := -1
	var last uint8
	for _, c := range chars {
		if starter >= 0 && (last == 0 || last < c.class) {
			r := nfcPair(out[starter].r, c.r)
			if r != 0 && (!legacy || !nfcTable[r].post15) {
				out[starter].r = r
				continue
			}
		}
		if c.class == 0 {
			starter = len(out)
		}
		out = append(out, c)
		last = c.class
	}
	return out
}

// Hangul syllables compose algorithmically. Precomposed syllables need no
// expansion: the only further composition is an LV syllable followed by T.
func nfcPair(a, b rune) rune {
	if a >= jamoL && a < jamoL+nLeading && b >= jamoV && b < jamoV+nVowels {
		return hangulStart + ((a-jamoL)*nVowels+(b-jamoV))*nTrailing
	}
	if a >= hangulStart && a < hangulEnd && (a-hangulStart)%nTrailing == 0 && b > jamoT && b < jamoT+nTrailing {
		return a + b - jamoT
	}
	return nfcPairs[[2]rune{a, b}]
}
