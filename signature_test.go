package keysmith

import (
	"bytes"
	"testing"
)

func TestNormalizeSignatureRS(t *testing.T) {
	sig, _ := ownerSignature(t)
	want := [64]byte(sig)
	for _, input := range [][]byte{sig, sig[:64], highS(sig), highS(sig)[:64]} {
		before := bytes.Clone(input)
		got, err := NormalizeSignatureRS(input)
		if err != nil || got != want {
			t.Fatalf("unexpected normalized signature: %v", err)
		}
		if !bytes.Equal(input, before) {
			t.Fatal("normalization changed the input")
		}
	}
	for _, input := range [][]byte{sig[:63], append(bytes.Clone(sig), 0), make([]byte, 64)} {
		got, err := NormalizeSignatureRS(input)
		assertRefused(t, err, CodeInvalidSignature)
		if got != ([64]byte{}) {
			t.Fatal("invalid signature produced key material")
		}
	}
}
