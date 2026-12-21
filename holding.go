package keysmith

import (
	"bytes"
	"fmt"
	"io"
	"strings"
)

// HeldKey is a key together with the node it can open. Its zero value
// behaves as a destroyed key. Methods are safe for concurrent use.
type HeldKey struct {
	desc   Descriptor
	secret *groupSecret
}

// NewHeldKey copies a 32-byte node key. The caller must know its descriptor.
// Use authenticated delivery to check a key received from someone else.
func NewHeldKey(desc Descriptor, key []byte) (*HeldKey, error) {
	if len(key) != keySize {
		return nil, refuse(CodeMalformed, "a node key must be 32 bytes")
	}
	return hold(desc, bytes.Clone(key)), nil
}

func hold(desc Descriptor, owned []byte) *HeldKey {
	return &HeldKey{desc: desc, secret: &groupSecret{key: (*[keySize]byte)(owned)}}
}

// Descriptor returns the public identity of the root node.
func (k *GroupKey) Descriptor() Descriptor { return Descriptor{Ref: k.ref} }

// Holding views the root as a held key. Destroying either destroys both.
func (k *GroupKey) Holding() *HeldKey {
	return &HeldKey{desc: k.Descriptor(), secret: k.secret}
}

// DeriveGroup returns an independent key for the given group.
func (k *GroupKey) DeriveGroup(group GroupPath) (*HeldKey, error) {
	if group.IsZero() {
		return nil, refuse(CodeBadGroup, "a group requires a path")
	}
	return k.Holding().WriteTarget(group)
}

// Descriptor returns the identity and scope of this node.
func (k *HeldKey) Descriptor() Descriptor { return k.desc }

// Destroy wipes the node key. Independently derived children remain usable.
func (k *HeldKey) Destroy() {
	if k != nil {
		k.secret.destroy()
	}
}

// Format hides the key and its labels.
func (HeldKey) Format(f fmt.State, _ rune) {
	_, _ = io.WriteString(f, "HeldKey(redacted)")
}

// KeyBytes returns an independent copy of the secret. Clear it after use.
func (k *HeldKey) KeyBytes() ([]byte, error) {
	var out []byte
	err := k.secret.withKey(func(key []byte) error { out = bytes.Clone(key); return nil })
	return out, err
}

// Commitment returns the public commitment of the held node.
func (k *HeldKey) Commitment() (Commitment, error) {
	var c Commitment
	err := k.secret.withKey(func(key []byte) (err error) { c, err = ComputeCommitment(key); return err })
	return c, err
}

// relative returns the path still to walk from parent to target.
func relative(parent, target GroupPath) (GroupPath, bool) {
	if parent.IsZero() {
		return target, true
	}
	if parent == target {
		return GroupPath{}, true
	}
	path, ok := strings.CutPrefix(target.path, parent.path+"/")
	if !ok {
		return GroupPath{}, false
	}
	return GroupPath{path: path}, true
}

// WriteTarget derives an independent holding for an absolute group path.
// The zero path selects the held group itself. A piece cannot be a target.
func (k *HeldKey) WriteTarget(group GroupPath) (*HeldKey, error) {
	var child *HeldKey
	err := k.secret.withKey(func(key []byte) error {
		if _, piece := k.desc.Node.Salt(); piece {
			return refuse(CodeNotCovered, "a piece key cannot write another piece")
		}
		parent, _ := k.desc.Node.Group()
		if group.IsZero() {
			group = parent
		}
		path, ok := relative(parent, group)
		if !ok {
			return refuse(CodeNotCovered, "the target lies outside the held group")
		}
		node, err := groupNode(key, path)
		if err != nil {
			return err
		}
		if path.IsZero() {
			node = bytes.Clone(node)
		}
		child = hold(Descriptor{Ref: k.desc.Ref, Node: GroupNode(group)}, node)
		return nil
	})
	return child, err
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
