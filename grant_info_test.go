package keysmith

import (
	"bytes"
	"reflect"
	"strings"
	"testing"
)

// Extend the upstream map with "n": {"x": 2} and "z": <raw CBOR>.
func grantWithInfo(wire, raw []byte) []byte {
	data := append(bytes.Clone(wire), 0x61, 'n', 0xa1, 0x61, 'x', 2, 0x61, 'z')
	data[0] += 2
	return append(data, raw...)
}

func TestRawGrantFieldRoundTrip(t *testing.T) {
	wire, aad := grantSample(t, "grant")
	for name, hex := range map[string]string{
		"array key":  "a1820102f5",
		"array keys": "a2810100810201",
		"map key":    "a1a1616b03f4",
		"mixed keys": "a3810100a1616b03f4f601",
		"nested":     "81a181a1810102a100f5",
		"max depth":  strings.Repeat("81", maxCBORDepth-3) + "a1810101",
	} {
		t.Run(name, func(t *testing.T) {
			want := unhex(t, hex)
			data := grantWithInfo(wire, want)
			g, err := ParseGrant(data)
			if err != nil {
				t.Fatal(err)
			}
			clear(data)
			raw, ok := g.Info["z"].(RawGrantField)
			if !ok || !bytes.Equal(raw, want) || !reflect.DeepEqual(g.Info["n"], map[any]any{"x": uint64(2)}) {
				t.Fatal("extension contents or types changed")
			}
			if got, err := g.aad(); err != nil || !bytes.Equal(got, aad) {
				t.Fatalf("extension changed authenticated data: %v", err)
			}
			encoded, err := g.MarshalBinary()
			if err != nil || !bytes.Equal(encoded, grantWithInfo(wire, want)) {
				t.Fatalf("extension did not round trip: %v", err)
			}
			raw[len(raw)-1] = 0xff
			_, err = g.MarshalBinary()
			assertRefused(t, err, CodeMalformed)
		})
	}
}

func TestRawGrantFieldRefusals(t *testing.T) {
	wire, _ := grantSample(t, "grant")
	grant, err := ParseGrant(wire)
	if err != nil {
		t.Fatal(err)
	}
	for name, hex := range map[string]string{
		"empty":              "",
		"long integer":       "a181180101",
		"integer as float":   "a181f9400001",
		"invalid UTF-8":      "a18161ff01",
		"duplicate keys":     "a2810100810101",
		"key order":          "a2810200810101",
		"indefinite key":     "a19f01ff01",
		"tagged key":         "a181c00101",
		"trailing data":      "a181010100",
		"noncanonical value": "a1810181f94000",
		"too deep":           strings.Repeat("81", maxCBORDepth-2) + "a1810101",
	} {
		t.Run(name, func(t *testing.T) {
			raw := RawGrantField(unhex(t, hex))
			_, err := ParseGrant(grantWithInfo(wire, raw))
			assertRefused(t, err, CodeMalformed)
			g := grant
			g.Info = map[string]any{"z": raw}
			_, err = g.MarshalBinary()
			assertRefused(t, err, CodeMalformed)
		})
	}
}

func TestGrantCompositeKeysOnlyInsideInfo(t *testing.T) {
	wire, _ := grantSample(t, "grant")
	data := append(bytes.Clone(wire), 0x81, 1, 2)
	data[0]++
	_, err := ParseGrant(data)
	assertRefused(t, err, CodeMalformed)

	// Replace the format number with a valid extension.
	data = append(bytes.Clone(wire[:2]), 0xa1, 0x81, 1, 2)
	_, err = ParseGrant(append(data, wire[3:]...))
	assertRefused(t, err, CodeMalformed)

	// A composite key in one field cannot make other fields less strict.
	data = grantWithInfo(wire, unhex(t, "a1810101"))
	data[0]++
	_, err = ParseGrant(append(data, 0x61, 'a', 0))
	assertRefused(t, err, CodeMalformed)
	_, err = ParseGrant(append(data, 0x61, 'z', 0))
	assertRefused(t, err, CodeMalformed)
}
