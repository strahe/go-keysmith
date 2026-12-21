package keysmith

import (
	"bytes"
	"maps"
	"testing"
)

func grantSample(t *testing.T, section string) (wire, aad []byte) {
	t.Helper()
	var v struct{ CBOR, AAD string }
	vector(t, section, &v)
	return unhex(t, v.CBOR), unhex(t, v.AAD)
}

func TestGrantEncodingVectors(t *testing.T) {
	_, ref := owner(t)
	for _, tc := range []struct{ section, node string }{
		{"grant", "group:admin/finance"},
		{"pieceGrant", "piece:0x000102030405060708090a0b0c0d0e0f"},
	} {
		t.Run(tc.section, func(t *testing.T) {
			wire, aad := grantSample(t, tc.section)
			g, err := ParseGrant(wire)
			if err != nil {
				t.Fatal(err)
			}
			if g.Ref != ref || g.Node.String() != tc.node || len(g.Info) != 0 {
				t.Fatal("grant fields differ from the vector")
			}
			if got, err := g.aad(); err != nil || !bytes.Equal(got, aad) {
				t.Fatalf("authenticated data differs from the vector: %v", err)
			}
			if got, err := g.MarshalBinary(); err != nil || !bytes.Equal(got, wire) {
				t.Fatalf("encoded grant differs from the vector: %v", err)
			}
		})
	}
}

func TestParseGrantFields(t *testing.T) {
	wire, _ := grantSample(t, "grant")
	v, err := decodeCBOR(wire)
	if err != nil {
		t.Fatal(err)
	}
	original := v.(map[any]any)
	for _, tc := range []struct {
		field any
		value any
		code  Code
	}{
		{uint64(7), true, CodeMalformed},
		{int64(-1), true, CodeMalformed},
		{false, true, CodeMalformed},
		{uint64(0), uint64(1), CodeFormat1},
		{uint64(0), "1", CodeFormat1},
		{uint64(0), "2", CodeMalformed},
		{uint64(0), uint64(3), CodeMalformed},
		{uint64(1), []byte("groupKey"), CodeMalformed},
		{uint64(1), "group:Finance", CodeBadGroup},
		{uint64(1), "piece:0x000102030405060708090A0B0C0D0E0F", CodeMalformed},
		{uint64(2), ownerLowercase, CodeMalformed},
		{uint64(3), make([]byte, 15), CodeMalformed},
		{uint64(4), make([]byte, 33), CodeMalformed},
		{uint64(5), make([]byte, 13), CodeMalformed},
		{uint64(6), make([]byte, 47), CodeMalformed},
	} {
		fields := maps.Clone(original)
		fields[tc.field] = tc.value
		input, err := encodeCBOR(fields)
		if err != nil {
			t.Fatal(err)
		}
		_, err = ParseGrant(input)
		assertRefused(t, err, tc.code, "Finance", ownerLowercase)
	}
	for field := range original {
		fields := maps.Clone(original)
		delete(fields, field)
		input, err := encodeCBOR(fields)
		if err != nil {
			t.Fatal(err)
		}
		_, err = ParseGrant(input)
		assertRefused(t, err, CodeMalformed)
	}
}
