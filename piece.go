package keysmith

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"log/slog"
)

const (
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

// NewPiece selects a fresh salt and derives a key for one encryption.
// The zero group defaults to the held group. Piece grants are read-only.
func (k *HeldKey) NewPiece(group GroupPath) (PieceKey, PieceLabels, error) {
	if _, piece := k.desc.Node.Salt(); piece {
		return nil, PieceLabels{}, refuse(CodeNotCovered, "a piece key cannot write another piece")
	}
	if group.IsZero() {
		group, _ = k.desc.Node.Group()
	}
	labels := NewPieceLabels(k.desc.Ref, NewSalt(), group)
	key, err := k.OpenPiece(labels)
	if err != nil {
		return nil, PieceLabels{}, err
	}
	return key, labels, nil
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

// OpenPiece derives a key only for labels covered by this holding.
func (k *HeldKey) OpenPiece(labels PieceLabels) (PieceKey, error) {
	var piece PieceKey
	err := k.secret.withKey(func(key []byte) (err error) {
		if labels.GroupKeyID != k.desc.Ref.GroupKeyID || labels.HasOwner() && labels.Owner != k.desc.Ref.Owner {
			return refuse(CodeNotCovered, "the piece belongs to another owner or group key")
		}
		piece, err = k.desc.Node.OpenPiece(key, labels)
		return err
	})
	return piece, err
}

// OpenPiece resolves a bare node key without owner or group key ID checks.
// Use [HeldKey.OpenPiece] whenever the descriptor is available.
func (n Node) OpenPiece(key []byte, labels PieceLabels) (PieceKey, error) {
	if len(key) != keySize {
		return nil, refuse(CodeMalformed, "a node key must be 32 bytes")
	}
	if salt, ok := n.Salt(); ok {
		if salt != labels.Salt {
			return nil, refuse(CodePieceMismatch, "the key names another piece")
		}
		return bytes.Clone(key), nil
	}
	group, _ := n.Group()
	path, ok := relative(group, labels.Group)
	if !ok {
		return nil, refuse(CodeNotCovered, "the held group does not contain the piece")
	}
	labels.Group = path
	return pieceKey(key, labels)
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

// Resolver returns a callback for the app_metadata of an FEE envelope.
// Authenticate the ciphertext before trusting its metadata.
func (k *HeldKey) Resolver() func(map[string]any) (PieceKey, error) {
	return func(meta map[string]any) (PieceKey, error) {
		l, err := ParsePieceLabels(meta)
		if err != nil {
			return nil, err
		}
		return k.OpenPiece(l)
	}
}
