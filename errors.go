package keysmith

import "errors"

// Code names the reason a value was refused. The values are the error codes
// of @filoz/keysmith.
type Code string

const (
	// CodeMalformed means a value is not in the form its kind requires.
	CodeMalformed Code = "malformed"
	// CodeBadGroup means a group name or path breaks the naming rules.
	CodeBadGroup Code = "bad-group"
	// CodeFormat1 means the data is in the format of keysmith 0.1.0, which
	// this package does not read.
	CodeFormat1 Code = "format-1"
	// CodeInvalidSignature means the signer did not return a usable ECDSA
	// signature.
	CodeInvalidSignature Code = "invalid-signature"
	// CodeWrongSigner means the signature is not from the group key's owner.
	CodeWrongSigner Code = "wrong-signer"
	// CodeNonDeterministicSigner means the signer returned two different
	// signatures for the same message.
	CodeNonDeterministicSigner Code = "non-deterministic-signer"
	// CodeCommitmentMismatch means the derived group key does not match the
	// recorded commitment.
	CodeCommitmentMismatch Code = "commitment-mismatch"
	// CodeNotCovered means the group key does not cover the piece its labels
	// describe.
	CodeNotCovered Code = "not-covered"
)

// Error reports a value this package refused. Match it with [errors.Is]
// against one of the Err values, or read Code after [errors.As].
//
// The message never contains the refused value or key material.
type Error struct {
	Code Code
	msg  string
}

// Error returns the message.
func (e *Error) Error() string {
	if e.msg == "" {
		return "keysmith: " + string(e.Code)
	}
	return "keysmith: " + e.msg
}

// Is reports whether target is an [*Error] with the same Code.
func (e *Error) Is(target error) bool {
	t, ok := target.(*Error)
	return ok && t != nil && t.Code == e.Code
}

var (
	// ErrMalformed matches an [*Error] with [CodeMalformed].
	ErrMalformed = &Error{Code: CodeMalformed}
	// ErrBadGroup matches an [*Error] with [CodeBadGroup].
	ErrBadGroup = &Error{Code: CodeBadGroup}
	// ErrFormat1 matches an [*Error] with [CodeFormat1].
	ErrFormat1 = &Error{Code: CodeFormat1}
	// ErrInvalidSignature matches an [*Error] with [CodeInvalidSignature].
	ErrInvalidSignature = &Error{Code: CodeInvalidSignature}
	// ErrWrongSigner matches an [*Error] with [CodeWrongSigner].
	ErrWrongSigner = &Error{Code: CodeWrongSigner}
	// ErrNonDeterministicSigner matches an [*Error] with
	// [CodeNonDeterministicSigner].
	ErrNonDeterministicSigner = &Error{Code: CodeNonDeterministicSigner}
	// ErrCommitmentMismatch matches an [*Error] with [CodeCommitmentMismatch].
	ErrCommitmentMismatch = &Error{Code: CodeCommitmentMismatch}
	// ErrNotCovered matches an [*Error] with [CodeNotCovered].
	ErrNotCovered = &Error{Code: CodeNotCovered}

	// ErrKeyDestroyed is returned when a group key was destroyed, or was not
	// returned by DeriveGroupKey.
	ErrKeyDestroyed = errors.New("keysmith: group key destroyed")
)

func refuse(code Code, msg string) error {
	return &Error{Code: code, msg: msg}
}
