package keysmith

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"math"
	"reflect"
	"strings"
)

const (
	infoGroup = "foc/acl/group/v2"
	infoPiece = "foc/acl/piece/v2"

	labelVersion  = "foc/v"
	labelOwner    = "foc/own"
	labelGroupKey = "foc/gkid"
	labelGroup    = "foc/group"
	labelSalt     = "foc/salt"

	// format1GroupKey is the label that keysmith 0.1.0 used for the group key id.
	format1GroupKey = "foc/ks"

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

// PieceLabels are the public values a reader needs to derive a piece's key
// again. They are stored with the piece, in the app_metadata header of its
// FEE envelope.
//
// Use [PieceLabels.HasOwner] to distinguish an absent owner from an
// envelope that explicitly names the zero address.
type PieceLabels struct {
	Owner      Address
	GroupKeyID GroupKeyID
	Group      GroupPath
	Salt       Salt

	explicitZeroOwner bool
}

// HasOwner reports whether the labels name an owner. A zero Owner in a
// struct literal means no owner.
func (l PieceLabels) HasOwner() bool {
	return l.Owner != (Address{}) || l.explicitZeroOwner
}

// MarshalJSON encodes the entries of AppMetadata.
func (l PieceLabels) MarshalJSON() ([]byte, error) {
	return json.Marshal(l.AppMetadata())
}

// UnmarshalJSON reads the entries of AppMetadata, with the checks of
// [ParsePieceLabels].
func (l *PieceLabels) UnmarshalJSON(data []byte) error {
	if string(data) == "null" {
		return nil
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	var entries any
	if err := decoder.Decode(&entries); err != nil {
		return err
	}
	labels, err := ParsePieceLabels(entries)
	if err != nil {
		return err
	}
	*l = labels
	return nil
}

// AppMetadata returns the labels as the entries to store in the envelope:
// "foc/v" as int64(2) and every other value as a string.
func (l PieceLabels) AppMetadata() map[string]any {
	m := map[string]any{
		labelVersion:  int64(2),
		labelGroupKey: l.GroupKeyID.String(),
		labelSalt:     l.Salt.String(),
	}
	if l.HasOwner() {
		m[labelOwner] = l.Owner.String()
	}
	if !l.Group.IsZero() {
		m[labelGroup] = l.Group.String()
	}
	return m
}

// ParsePieceLabels reads the labels from an envelope's decoded app_metadata:
// a map[string]any or a map[any]any. Entries it does not know are ignored.
//
// It returns [ErrFormat1] for labels written by keysmith 0.1.0,
// [ErrBadGroup] for a group path that breaks the rules of [GroupPath], and
// [ErrMalformed] for anything else it cannot read.
func ParsePieceLabels(appMetadata any) (PieceLabels, error) {
	var labels PieceLabels
	get, ok := labelLookup(appMetadata)
	if !ok {
		return labels, refuse(CodeMalformed, "a piece's envelope metadata must be a map")
	}

	id, hasID := get(labelGroupKey)
	if _, format1 := get(format1GroupKey); format1 && !hasID {
		return labels, refuse(CodeFormat1, "a piece labelled by keysmith 0.1.0 is not supported")
	}
	version, _ := get(labelVersion)
	switch labelFormat(version) {
	case 2:
	case 1:
		return labels, refuse(CodeFormat1, "a piece labelled by keysmith 0.1.0 is not supported")
	default:
		return labels, refuse(CodeMalformed, "unsupported piece label version")
	}

	var err error
	idText, ok := id.(string)
	if !ok {
		return labels, refuse(CodeMalformed, "foc/gkid must be a string")
	}
	if labels.GroupKeyID, err = ParseGroupKeyID(idText); err != nil {
		return PieceLabels{}, err
	}

	if group, _ := get(labelGroup); group != nil {
		path, ok := group.(string)
		if !ok {
			return PieceLabels{}, refuse(CodeMalformed, "foc/group must be a string")
		}
		if labels.Group, err = ParseGroupPath(path); err != nil {
			return PieceLabels{}, err
		}
	}

	if owner, _ := get(labelOwner); !falsy(owner) {
		text, _ := owner.(string)
		if labels.Owner, ok = decodeAddress(text); !ok {
			return PieceLabels{}, refuse(CodeMalformed, "foc/own must be an address")
		}
		labels.explicitZeroOwner = labels.Owner == (Address{})
	}

	salt, _ := get(labelSalt)
	saltText, ok := salt.(string)
	if !ok {
		return PieceLabels{}, refuse(CodeMalformed, "foc/salt must be a string")
	}
	if labels.Salt, err = ParseSalt(saltText); err != nil {
		return PieceLabels{}, err
	}
	return labels, nil
}

func labelLookup(appMetadata any) (func(key string) (any, bool), bool) {
	switch m := appMetadata.(type) {
	case map[string]any:
		return func(key string) (any, bool) {
			v, ok := m[key]
			return v, ok
		}, m != nil
	case map[any]any:
		return func(key string) (any, bool) {
			v, ok := m[key]
			return v, ok
		}, m != nil
	}
	return nil, false
}

// labelFormat reports which keysmith format a "foc/v" value names: 2, 1, or
// 0 for anything else. A number counts by its value, whatever Go type the
// decoder chose; the only string that counts is "1".
func labelFormat(v any) int {
	if v == "1" {
		return 1
	}
	switch n, _ := numberOf(v); n {
	case 2:
		return 2
	case 1:
		return 1
	}
	return 0
}

// falsy reports whether v is an absent "foc/own" or one of the empty values a
// loosely typed writer may have stored: those mean the piece names no owner.
func falsy(v any) bool {
	switch v := v.(type) {
	case nil:
		return true
	case string:
		return v == ""
	case bool:
		return !v
	}
	n, ok := numberOf(v)
	return ok && (n == 0 || math.IsNaN(n))
}

// numberOf returns v as a number if a CBOR or JSON decoder could have
// produced it for one: an integer or float of any size, or a json.Number.
func numberOf(v any) (float64, bool) {
	switch rv := reflect.ValueOf(v); {
	case rv.CanInt():
		return float64(rv.Int()), true
	case rv.CanUint():
		return float64(rv.Uint()), true
	case rv.CanFloat():
		return rv.Float(), true
	case rv.Kind() == reflect.String:
		if n, ok := v.(interface{ Float64() (float64, error) }); ok {
			f, err := n.Float64()
			return f, err == nil
		}
	}
	return 0, false
}

// NewPiece returns the key for one new piece and the labels to store with
// it. Every call draws a fresh random salt, so every call returns a
// different key: call it once for each encryption, including a retry.
//
// A zero group puts the piece directly under the group key.
func (k *GroupKey) NewPiece(group GroupPath) (PieceKey, PieceLabels, error) {
	labels := PieceLabels{Owner: k.ref.Owner, GroupKeyID: k.ref.GroupKeyID, Group: group}
	_, _ = rand.Read(labels.Salt[:])
	var piece PieceKey
	err := k.withKey(func(groupKey []byte) (err error) {
		piece, err = pieceKey(groupKey, labels)
		return err
	})
	if err != nil {
		return nil, PieceLabels{}, err
	}
	return piece, labels, nil
}

// OpenPiece returns the key of the piece that labels describe.
//
// It returns [ErrNotCovered] if the labels name another group key id, or
// name an owner other than this key's.
func (k *GroupKey) OpenPiece(labels PieceLabels) (PieceKey, error) {
	var piece PieceKey
	err := k.withKey(func(groupKey []byte) (err error) {
		if labels.GroupKeyID != k.ref.GroupKeyID {
			return refuse(CodeNotCovered, "the piece's labels name another group key")
		}
		if labels.HasOwner() && labels.Owner != k.ref.Owner {
			return refuse(CodeNotCovered, "the piece's labels name another owner")
		}
		piece, err = pieceKey(groupKey, labels)
		return err
	})
	return piece, err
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
	return deriveKey(node, nil, infoPiece+labels.Salt.String(), keySize)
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
