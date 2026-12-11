package keysmith

import (
	"crypto/rand"
	"encoding/hex"
	"strings"
)

// Address is a 20-byte wallet address.
type Address [20]byte

// ParseAddress parses "0x" followed by 40 hex digits. The digits are either
// all lowercase or carry a valid EIP-55 checksum.
func ParseAddress(s string) (Address, error) {
	a, ok := decodeAddress(s)
	if !ok || (s != a.String() && s != a.checksum()) {
		return Address{}, refuse(CodeMalformed, "not an address")
	}
	return a, nil
}

// String returns the address as "0x" followed by 40 lowercase hex digits.
func (a Address) String() string {
	return "0x" + hex.EncodeToString(a[:])
}

// MarshalText returns the same text as String.
func (a Address) MarshalText() ([]byte, error) {
	return []byte(a.String()), nil
}

// UnmarshalText parses text as [ParseAddress] does.
func (a *Address) UnmarshalText(text []byte) error {
	return unmarshalText(a, text, ParseAddress)
}

func decodeAddress(s string) (Address, bool) {
	var a Address
	if len(s) != 2+2*len(a) || s[:2] != "0x" {
		return a, false
	}
	if _, err := hex.Decode(a[:], []byte(s[2:])); err != nil {
		return Address{}, false
	}
	return a, true
}

func (a Address) checksum() string {
	out := []byte(a.String())
	digits := out[2:]
	sum := keccak256(digits)
	for i, c := range digits {
		nibble := sum[i/2] >> 4
		if i%2 == 1 {
			nibble = sum[i/2] & 0x0f
		}
		if c >= 'a' && nibble >= 8 {
			digits[i] = c - 'a' + 'A'
		}
	}
	return string(out)
}

// GroupKeyID identifies one group key of a wallet. It is public.
type GroupKeyID [16]byte

// NewGroupKeyID returns a random group key id.
func NewGroupKeyID() GroupKeyID {
	var id GroupKeyID
	_, _ = rand.Read(id[:])
	return id
}

// ParseGroupKeyID parses "0x" or "0X" followed by 32 hex digits in either case.
func ParseGroupKeyID(s string) (GroupKeyID, error) {
	id, ok := decodeHex16(s)
	if !ok {
		return GroupKeyID{}, refuse(CodeMalformed, "a group key id is 16 bytes of hex")
	}
	return id, nil
}

// String returns the id as "0x" followed by 32 lowercase hex digits.
func (id GroupKeyID) String() string {
	return "0x" + hex.EncodeToString(id[:])
}

// MarshalText returns the same text as String.
func (id GroupKeyID) MarshalText() ([]byte, error) {
	return []byte(id.String()), nil
}

// UnmarshalText parses text as [ParseGroupKeyID] does.
func (id *GroupKeyID) UnmarshalText(text []byte) error {
	return unmarshalText(id, text, ParseGroupKeyID)
}

// Salt is the random value that makes one piece's key unique. It is public
// and travels in the piece's labels.
type Salt [16]byte

// ParseSalt parses "0x" or "0X" followed by 32 hex digits in either case.
func ParseSalt(s string) (Salt, error) {
	salt, ok := decodeHex16(s)
	if !ok {
		return Salt{}, refuse(CodeMalformed, "a piece salt is 16 bytes of hex")
	}
	return salt, nil
}

// String returns the salt as "0x" followed by 32 lowercase hex digits.
func (s Salt) String() string {
	return "0x" + hex.EncodeToString(s[:])
}

// MarshalText returns the same text as String.
func (s Salt) MarshalText() ([]byte, error) {
	return []byte(s.String()), nil
}

// UnmarshalText parses text as [ParseSalt] does.
func (s *Salt) UnmarshalText(text []byte) error {
	return unmarshalText(s, text, ParseSalt)
}

func decodeHex16(s string) ([16]byte, bool) {
	var b [16]byte
	lower := strings.ToLower(s)
	if len(lower) != 2+2*len(b) || lower[:2] != "0x" {
		return b, false
	}
	if _, err := hex.Decode(b[:], []byte(lower[2:])); err != nil {
		return [16]byte{}, false
	}
	return b, true
}

// Commitment is the public value that identifies a group key without
// revealing it. It is recorded in data set metadata.
type Commitment [16]byte

const commitmentPrefix = "v2."

// ParseCommitment parses "v2." followed by 32 lowercase hex digits. A value
// that starts with "v1." is refused with [ErrFormat1].
func ParseCommitment(s string) (Commitment, error) {
	var c Commitment
	if strings.HasPrefix(s, "v1.") {
		return c, refuse(CodeFormat1, "a commitment from keysmith 0.1.0 is not supported")
	}
	digits, ok := strings.CutPrefix(s, commitmentPrefix)
	if !ok || len(digits) != 2*len(c) || digits != strings.ToLower(digits) {
		return c, refuse(CodeMalformed, "not a group key commitment")
	}
	if _, err := hex.Decode(c[:], []byte(digits)); err != nil {
		return Commitment{}, refuse(CodeMalformed, "not a group key commitment")
	}
	return c, nil
}

// String returns the commitment as "v2." followed by 32 lowercase hex digits.
func (c Commitment) String() string {
	return commitmentPrefix + hex.EncodeToString(c[:])
}

// MarshalText returns the same text as String.
func (c Commitment) MarshalText() ([]byte, error) {
	return []byte(c.String()), nil
}

// UnmarshalText parses text as [ParseCommitment] does.
func (c *Commitment) UnmarshalText(text []byte) error {
	return unmarshalText(c, text, ParseCommitment)
}

func unmarshalText[T any](v *T, text []byte, parse func(string) (T, error)) error {
	parsed, err := parse(string(text))
	if err != nil {
		return err
	}
	*v = parsed
	return nil
}

// GroupKeyRef names one group key: the wallet that owns it and its id.
type GroupKeyRef struct {
	Owner      Address
	GroupKeyID GroupKeyID
}
