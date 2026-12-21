package keysmith

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"log/slog"
	"strings"
)

const (
	infoGroup = "foc/acl/group/v2"
	infoPiece = "foc/acl/piece/v2"

	redactedPieceKey = "PieceKey(redacted)"
)

// PieceKey is the 32-byte key that encrypts one piece: the content
// encryption key of its FEE envelope. Clear it after use.
//
// Format, LogValue and MarshalText keep the key out of the fmt verbs, out of
// log/slog, and out of encoding/json and other encoders that call
// MarshalText. They do not cover a PieceKey in an unexported struct field, or
// the bytes after a conversion to []byte.
type PieceKey []byte

// Format prints a placeholder instead of the key.
func (PieceKey) Format(f fmt.State, _ rune) {
	_, _ = io.WriteString(f, redactedPieceKey)
}

// LogValue returns a placeholder instead of the key.
func (PieceKey) LogValue() slog.Value {
	return slog.StringValue(redactedPieceKey)
}

// MarshalText returns a placeholder instead of the key.
func (PieceKey) MarshalText() ([]byte, error) {
	return []byte(redactedPieceKey), nil
}

// NewSalt returns a fresh 16-byte salt for one piece.
func NewSalt() Salt {
	var salt Salt
	_, _ = rand.Read(salt[:])
	return salt
}

// DerivePieceKey derives a piece key from a 32-byte node key and a nonempty
// salt. FEE labels require a 16-byte salt. Use [NewSalt] for each encryption.
func DerivePieceKey(nodeKey, salt []byte) (PieceKey, error) {
	if len(nodeKey) != keySize {
		return nil, refuse(CodeMalformed, "a node key must be 32 bytes")
	}
	if len(salt) == 0 {
		return nil, refuse(CodeMalformed, "a piece salt must be nonempty")
	}
	return deriveKey(nodeKey, nil, infoPiece+"0x"+hex.EncodeToString(salt), keySize)
}

// NewPiece returns the key for one new piece and the labels to store with
// it. Every call draws a fresh random salt, so every call returns a
// different key: call it once for each encryption, including a retry.
//
// A zero group puts the piece directly under the group key.
func (k *GroupKey) NewPiece(group GroupPath) (PieceKey, PieceLabels, error) {
	return k.Holding().NewPiece(group)
}

// OpenPiece returns the key of the piece that labels describe.
//
// It returns [ErrNotCovered] if the labels name another group key id, or
// name an owner other than this key's.
func (k *GroupKey) OpenPiece(labels PieceLabels) (PieceKey, error) {
	return k.Holding().OpenPiece(labels)
}

// OpenPieceWithLegacyZeroOwner recovers a local piece whose envelope used
// the zero address to mean no owner. It still checks the group key id and
// any nonzero owner. Use [GroupKey.OpenPiece] for other pieces.
func (k *GroupKey) OpenPieceWithLegacyZeroOwner(labels PieceLabels) (PieceKey, error) {
	labels.explicitZeroOwner = false
	return k.OpenPiece(labels)
}

func pieceKey(groupKey []byte, labels PieceLabels) (PieceKey, error) {
	node, err := groupNode(groupKey, labels.Group)
	if err != nil {
		return nil, err
	}
	if !labels.Group.IsZero() {
		defer clear(node)
	}
	return DerivePieceKey(node, labels.Salt[:])
}

// groupNode returns the key of group: groupKey itself for the zero group,
// otherwise a new key derived one name at a time.
func groupNode(groupKey []byte, group GroupPath) ([]byte, error) {
	node := groupKey
	if group.IsZero() {
		return node, nil
	}
	for name := range strings.SplitSeq(group.path, "/") {
		next, err := deriveKey(node, nil, infoGroup+name, keySize)
		if &node[0] != &groupKey[0] {
			clear(node)
		}
		if err != nil {
			return nil, err
		}
		node = next
	}
	return node, nil
}
