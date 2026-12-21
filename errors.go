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
	// CodeInvalidSignature means an ECDSA signature is invalid.
	CodeInvalidSignature Code = "invalid-signature"
	// CodeWrongSigner means a signature is from the wrong wallet.
	CodeWrongSigner Code = "wrong-signer"
	// CodeNonDeterministicSigner means the signer returned two different
	// signatures for the same message.
	CodeNonDeterministicSigner Code = "non-deterministic-signer"
	// CodeCommitmentMismatch means a key does not match its commitment.
	CodeCommitmentMismatch Code = "commitment-mismatch"
	// CodeNotCovered means a key or claim does not cover the target.
	CodeNotCovered Code = "not-covered"
	// CodeExpired means a claim or read request has expired.
	CodeExpired Code = "expired"
	// CodeNeedsPieceLabels means the operation requires the piece's labels.
	CodeNeedsPieceLabels Code = "needs-piece-labels"
	// CodePieceMismatch means the request or claim names a different piece.
	CodePieceMismatch Code = "piece-mismatch"
	// CodeUnwrapFailed means the grant's key could not be unwrapped.
	CodeUnwrapFailed Code = "unwrap-failed"
	// CodeWidens means a delegation exceeds the parent claim's authority.
	CodeWidens Code = "widens"
	// CodeWrongBearer means the delivery is for another recipient.
	CodeWrongBearer Code = "wrong-bearer"
)

// Error reports a value this package refused. Match it with [errors.Is]
// against one of the Err values, or read Code after [errors.As].
//
// The message never contains the refused value or key material.
type Error struct {
	Code Code
	// LinkIndex is the zero-based index of the failed claim, if applicable.
	LinkIndex *int `json:",omitempty"`
	// Cause is the underlying Keysmith error code, if available.
	Cause Code `json:",omitempty"`
	msg   string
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
	// ErrExpired matches an [*Error] with [CodeExpired].
	ErrExpired = &Error{Code: CodeExpired}
	// ErrNeedsPieceLabels matches an [*Error] with [CodeNeedsPieceLabels].
	ErrNeedsPieceLabels = &Error{Code: CodeNeedsPieceLabels}
	// ErrPieceMismatch matches an [*Error] with [CodePieceMismatch].
	ErrPieceMismatch = &Error{Code: CodePieceMismatch}
	// ErrUnwrapFailed matches an [*Error] with [CodeUnwrapFailed].
	ErrUnwrapFailed = &Error{Code: CodeUnwrapFailed}
	// ErrWidens matches an [*Error] with [CodeWidens].
	ErrWidens = &Error{Code: CodeWidens}
	// ErrWrongBearer matches an [*Error] with [CodeWrongBearer].
	ErrWrongBearer = &Error{Code: CodeWrongBearer}

	// ErrKeyDestroyed is returned when a group key was destroyed, or was not
	// returned by DeriveGroupKey.
	ErrKeyDestroyed = errors.New("keysmith: group key destroyed")
)

func refuse(code Code, msg string) error {
	return &Error{Code: code, msg: msg}
}

func refuseWithCause(code Code, msg string, err error) error {
	e := &Error{Code: code, msg: msg}
	var cause *Error
	if errors.As(err, &cause) && cause != nil {
		e.Cause = cause.Code
	}
	return e
}

func atLink(err error, index int) error {
	var e *Error
	if !errors.As(err, &e) || e == nil {
		return err
	}
	link := *e
	link.LinkIndex = &index
	return &link
}
