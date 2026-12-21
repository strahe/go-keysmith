package keysmith

import (
	"bytes"
	"math"
	"reflect"
	"testing"
)

func TestCBORCanonicalValues(t *testing.T) {
	// Encodings from cborg 7.0.0, as used by Keysmith 0.3.1.
	for _, tc := range []struct {
		name string
		v    any
		hex  string
	}{
		{"min integer", int64(-maxSafeInteger), "3b001ffffffffffffe"},
		{"max integer", uint64(maxSafeInteger), "1b001fffffffffffff"},
		{"min integer as float", float64(-maxSafeInteger), "3b001ffffffffffffe"},
		{"max integer as float", float64(maxSafeInteger), "1b001fffffffffffff"},
		{"out of range positive float", float64(1 << 53), "fa5a000000"},
		{"out of range negative float", float64(-1 << 53), "fada000000"},
		{"negative zero", math.Copysign(0, -1), "00"},
		{"NaN", math.NaN(), "f97e00"},
		{"infinity", math.Inf(1), "f97c00"},
		{"negative infinity", math.Inf(-1), "f9fc00"},
		{"empty bytes", []byte{}, "40"},
		{"array", []any{1, 2.0, float32(1.5), 3 * 0x1p-24, "test", false, nil}, "870102f93e00f900036474657374f4f6"},
		{"mixed map", map[any]any{
			ByteStringKey("\x00\xff"): []any{1, 2},
			"z":                       false, "aa": 2.0, -1: 0, uint64(maxSafeInteger): true, 0: 1,
		}, "a600011b001ffffffffffffff520004200ff820102617af462616102"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			want := unhex(t, tc.hex)
			data, err := encodeCBOR(tc.v)
			if err != nil || !bytes.Equal(data, want) {
				t.Fatalf("encoding: %x, %v, want %x", data, err, want)
			}
			if _, err := decodeCBOR(want); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestCBORNestedMap(t *testing.T) {
	input := map[string]any{"info": map[any]any{
		"key": []byte("text"), ByteStringKey("key"): []any{2.0, -1, 3.5},
	}}
	data, err := encodeCBOR(input)
	if err != nil {
		t.Fatal(err)
	}
	got, err := decodeCBOR(data)
	if err != nil {
		t.Fatal(err)
	}
	clear(data)
	want := map[any]any{"info": map[any]any{
		"key": []byte("text"), ByteStringKey("key"): []any{uint64(2), int64(-1), 3.5},
	}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("map contents or types changed: %#v", got)
	}
}

func TestCBORRejectsNonCanonicalInput(t *testing.T) {
	for name, hex := range map[string]string{
		"tag":                       "c001",
		"indefinite":                "9f01ff",
		"trailing data":             "8000",
		"invalid text":              "61ff",
		"undefined":                 "81f7",
		"simple value":              "f820",
		"duplicate text key":        "a266736563726574006673656372657401",
		"duplicate bytes key":       "a241ff0141ff02",
		"duplicate NaN key":         "a2f97e0001f97e0002",
		"out of order":              "a202010001",
		"long integer":              "1801",
		"integer above safe range":  "1b0020000000000000",
		"integer below safe range":  "3b001fffffffffffff",
		"integer as float":          "f94000",
		"float32 instead of half":   "fa34400000",
		"nested noncanonical float": "a1617881f94000",
	} {
		t.Run(name, func(t *testing.T) {
			_, err := decodeCBOR(unhex(t, hex))
			assertRefused(t, err, CodeMalformed, "secret")
		})
	}
}

func TestCBORRejectsUnsupportedInput(t *testing.T) {
	cycle := map[string]any{}
	cycle["self"] = cycle
	for _, v := range []any{
		cycle, "\xff",
		struct{}{},
		uint64(1 << 53), int64(-1 << 53),
		map[any]any{uint64(2): 1, float64(2): 2},
		map[any]any{"\xff": 1},
	} {
		_, err := encodeCBOR(v)
		assertRefused(t, err, CodeMalformed)
	}
}
