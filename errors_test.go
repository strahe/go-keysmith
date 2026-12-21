package keysmith

import (
	"encoding/json"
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
