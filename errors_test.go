package keysmith

import (
	"errors"
	"fmt"
	"strings"
	"testing"
)

// sentinels maps each error code, spelled as upstream spells it, to the value
// callers match with errors.Is.
var sentinels = map[Code]*Error{
	"expired":                  ErrExpired,
	"needs-piece-labels":       ErrNeedsPieceLabels,
	"piece-mismatch":           ErrPieceMismatch,
	"unwrap-failed":            ErrUnwrapFailed,
	"widens":                   ErrWidens,
	"wrong-bearer":             ErrWrongBearer,
	"malformed":                ErrMalformed,
	"bad-group":                ErrBadGroup,
	"format-1":                 ErrFormat1,
	"invalid-signature":        ErrInvalidSignature,
	"wrong-signer":             ErrWrongSigner,
	"non-deterministic-signer": ErrNonDeterministicSigner,
	"commitment-mismatch":      ErrCommitmentMismatch,
	"not-covered":              ErrNotCovered,
}

// assertRefused checks that err carries code, matches the sentinel of that
// code and no other, and repeats none of the secrets.
func assertRefused(t *testing.T, err error, code Code, secrets ...string) {
	t.Helper()
	var e *Error
	if !errors.As(err, &e) {
		t.Fatalf("got %v, want an *Error with code %s", err, code)
	}
	if e.Code != code {
		t.Fatalf("code %s, want %s", e.Code, code)
	}
	if _, known := sentinels[code]; !known {
		t.Fatalf("no sentinel for code %s", code)
	}
	for c, sentinel := range sentinels {
		if errors.Is(err, sentinel) != (c == code) {
			t.Fatalf("an error with code %s: errors.Is against the %s sentinel is %t", code, c, c != code)
		}
	}
	message := strings.ToLower(err.Error())
	for _, secret := range secrets {
		if secret != "" && strings.Contains(message, strings.ToLower(secret)) {
			t.Fatalf("message %q repeats a refused or secret value", err.Error())
		}
	}
}

func TestErrorMatchesByCodeWhenWrapped(t *testing.T) {
	err := fmt.Errorf("open: %w", refuse(CodeBadGroup, "a group path is at most 128 bytes"))
	assertRefused(t, err, CodeBadGroup)

	var none *Error
	if errors.Is(err, none) {
		t.Fatal("errors.Is matches a nil *Error")
	}
}
