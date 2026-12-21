package keysmith

import (
	"bytes"
	"unicode/utf8"

	"golang.org/x/crypto/argon2"

	"github.com/strahe/go-keysmith/internal/nfc"
)

// Prepare both spellings from the original bytes before calling the signer.
// An older normalization cannot be reconstructed from the newer one.
func (o deriveOptions) passwordForms() (primary, fallback []byte, err error) {
	if o.legacyUnicode15 && (!o.hasPassword || o.commitment != nil) {
		return nil, nil, refuse(CodeMalformed, "Unicode 15 recovery requires a password and no recorded commitment")
	}
	if !o.hasPassword {
		return nil, nil, nil
	}
	if len(o.password) == 0 || !utf8.Valid(o.password) {
		return nil, nil, refuse(CodeMalformed, "a password must be non-empty, well-formed UTF-8")
	}
	if o.legacyUnicode15 {
		if !nfc.LegacyAllowed(o.password) {
			return nil, nil, refuse(CodeMalformed, "password exceeds the Unicode 15 recovery limit")
		}
		return nfc.Normalize(o.password, true), nil, nil
	}
	primary = nfc.Normalize(o.password, false)
	if o.commitment != nil && nfc.LegacyAllowed(o.password) {
		fallback = nfc.Normalize(o.password, true)
		if bytes.Equal(primary, fallback) {
			clear(fallback)
			fallback = nil
		}
	}
	return primary, fallback, nil
}

func passwordSalt(password, digest []byte) []byte {
	return argon2.IDKey(password, digest, 3, 64*1024, 1, keySize)
}
