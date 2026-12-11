package keysmith

import (
	"bytes"
	"unicode/utf8"

	"golang.org/x/crypto/argon2"
	"golang.org/x/text/unicode/norm"
)

// graphemeJoiner is what the norm package inserts into a run of more than 30
// combining characters. Other NFC implementations do not, so a password that
// gains one would derive a different key here than elsewhere.
var graphemeJoiner = []byte("\u034f")

// passwordBytes returns the UTF-8 of the password's NFC form in a buffer the
// caller owns and clears.
func passwordBytes(password []byte) ([]byte, error) {
	if len(password) == 0 || !utf8.Valid(password) {
		return nil, refuse(CodeMalformed, "a password must be non-empty, well-formed UTF-8")
	}
	nfc := norm.NFC.Append(make([]byte, 0, 3*len(password)), password...)
	if bytes.Count(nfc, graphemeJoiner) != bytes.Count(password, graphemeJoiner) {
		clear(nfc)
		return nil, refuse(CodeMalformed, "a password must not have a run of more than 30 combining characters")
	}
	return nfc, nil
}

// passwordSalt stretches a password into the HKDF salt of a group key. The
// parameters are part of the format.
func passwordSalt(password, digest []byte) []byte {
	return argon2.IDKey(password, digest, 3, 64*1024, 1, keySize)
}
