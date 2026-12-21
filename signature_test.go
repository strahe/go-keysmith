package keysmith

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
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

func TestClaimErrorContext(t *testing.T) {
	for code, sentinel := range sentinels {
		err := atLink(sentinel, 0)
		assertRefused(t, err, code)
		var e *Error
		if !errors.As(err, &e) || e.LinkIndex == nil || *e.LinkIndex != 0 || sentinel.LinkIndex != nil {
			t.Fatalf("%s: failed to distinguish the root link from an absent index", code)
		}
	}

	const secret = "private label"
	cause := fmt.Errorf("%s: %w", secret, ErrBadGroup)
	err := atLink(refuseWithCause(CodeMalformed, "invalid claim", cause), 1)
	assertRefused(t, err, CodeMalformed, secret)
	var e *Error
	if !errors.As(err, &e) || e.Cause != CodeBadGroup || e.LinkIndex == nil || *e.LinkIndex != 1 {
		t.Fatal("missing claim error context")
	}
	data, jsonErr := json.Marshal(err)
	if jsonErr != nil || strings.Contains(string(data), secret) || strings.Contains(fmt.Sprintf("%#v", err), secret) {
		t.Fatal("claim error retained the original message")
	}
}
