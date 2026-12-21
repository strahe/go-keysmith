package keysmith

import (
	"bytes"
	"context"
	"errors"
	"testing"
)

func TestClaimSignatureNormalization(t *testing.T) {
	raw, ref := ownerSignature(t)
	want := [65]byte(raw)
	want[64] += 27
	for _, input := range [][]byte{raw, highS(raw)} {
		for _, offset := range []byte{0, 27} {
			sig := [65]byte(input)
			sig[64] += offset
			before := sig
			signer := &replaySigner{sigs: [][]byte{sig[:]}}
			got, err := signClaim(t.Context(), signer, ref.Message())
			if err != nil || got != want || signer.calls != 1 {
				t.Fatalf("claim normalization failed: %v", err)
			}
			if sig != before {
				t.Fatal("normalization changed the signer's buffer")
			}
			if sig != want {
				assertRefused(t, validateWireSignature(sig), CodeInvalidSignature)
				_, err = recoverClaim(ref.Message(), sig)
				assertRefused(t, err, CodeInvalidSignature)
			}
		}
	}
	if got, err := recoverClaim(ref.Message(), want); err != nil || got != ref.Owner {
		t.Fatalf("failed to recover the owner: %v", err)
	}
}

func TestClaimSignatureRefusals(t *testing.T) {
	raw, ref := ownerSignature(t)
	raw[64] += 27
	zeroR, zeroS := [65]byte(raw), [65]byte(raw)
	clear(zeroR[:32])
	clear(zeroS[32:64])
	for _, input := range [][]byte{
		raw[:64], append(bytes.Clone(raw), 0),
		append(bytes.Clone(raw[:64]), 2), append(bytes.Clone(raw[:64]), 29),
		zeroR[:], zeroS[:],
	} {
		signer := &replaySigner{sigs: [][]byte{input}}
		_, err := signClaim(t.Context(), signer, ref.Message())
		assertRefused(t, err, CodeInvalidSignature)
		if len(input) == 65 {
			assertRefused(t, validateWireSignature([65]byte(input)), CodeInvalidSignature)
		}
	}

	rejected := errors.New("wallet declined")
	signer := SignerFunc(func(context.Context, SignRequest) ([]byte, error) { return nil, rejected })
	if _, err := signClaim(t.Context(), signer, ref.Message()); !errors.Is(err, rejected) {
		t.Fatalf("signer error was lost: %v", err)
	}
}
