package keysmith

import (
	"bytes"
	"encoding/json"
	"math"
	"reflect"
)

const (
	labelVersion  = "foc/v"
	labelOwner    = "foc/own"
	labelGroupKey = "foc/gkid"
	labelGroup    = "foc/group"
	labelSalt     = "foc/salt"

	// format1GroupKey is the label that keysmith 0.1.0 used for the group key id.
	format1GroupKey = "foc/ks"
)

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

// NewPieceLabels names a piece under ref. Use a fresh salt for each write.
func NewPieceLabels(ref GroupKeyRef, salt Salt, group GroupPath) PieceLabels {
	return PieceLabels{
		Owner:             ref.Owner,
		GroupKeyID:        ref.GroupKeyID,
		Group:             group,
		Salt:              salt,
		explicitZeroOwner: ref.Owner == (Address{}),
	}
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
	var l ClaimLabels
	switch m := appMetadata.(type) {
	case map[string]any:
		l = m
	case ClaimLabels:
		l = m
	case map[any]any:
		if m != nil {
			l = make(ClaimLabels)
			for _, key := range [...]string{labelVersion, labelGroupKey, format1GroupKey, labelGroup, labelOwner, labelSalt} {
				if v, ok := m[key]; ok {
					l[key] = v
				}
			}
		}
	}
	if l == nil {
		return PieceLabels{}, refuse(CodeMalformed, "a piece's envelope metadata must be a map")
	}
	return l.parse(false)
}

// ClaimLabels are the raw labels a provider reads for a claim. Each check
// reads only the fields it needs. The version can be absent, 2 or "2".
type ClaimLabels map[string]any

// ClaimLabels returns a fresh map of the piece's labels for claim checks.
func (l PieceLabels) ClaimLabels() ClaimLabels {
	return l.AppMetadata()
}

func (l ClaimLabels) asPieceLabels() (PieceLabels, error) {
	return l.parse(true)
}

func (l ClaimLabels) parse(claim bool) (PieceLabels, error) {
	id, err := l.readID(claim)
	if err != nil {
		return PieceLabels{}, err
	}
	group, err := l.group()
	if err != nil {
		return PieceLabels{}, err
	}
	owner, present, err := l.owner()
	if err != nil {
		return PieceLabels{}, err
	}
	salt, err := l.salt()
	if err != nil {
		return PieceLabels{}, err
	}
	return PieceLabels{
		Owner: owner, GroupKeyID: id, Group: group, Salt: salt,
		explicitZeroOwner: present && owner == (Address{}),
	}, nil
}

func (l ClaimLabels) id() (GroupKeyID, error) {
	return l.readID(true)
}

func (l ClaimLabels) readID(claim bool) (GroupKeyID, error) {
	id, hasID := l[labelGroupKey]
	if _, format1 := l[format1GroupKey]; format1 && !hasID {
		return GroupKeyID{}, refuse(CodeFormat1, "a piece labelled by keysmith 0.1.0 is not supported")
	}
	version, present := l[labelVersion]
	if claim && (!present || version == "2") {
		version = 2
	}
	switch labelFormat(version) {
	case 2:
	case 1:
		return GroupKeyID{}, refuse(CodeFormat1, "a piece labelled by keysmith 0.1.0 is not supported")
	default:
		return GroupKeyID{}, refuse(CodeMalformed, "unsupported piece label version")
	}
	text, ok := id.(string)
	if !ok {
		return GroupKeyID{}, refuse(CodeMalformed, "foc/gkid must be a string")
	}
	return ParseGroupKeyID(text)
}

func (l ClaimLabels) group() (GroupPath, error) {
	if l[labelGroup] == nil {
		return GroupPath{}, nil
	}
	path, ok := l[labelGroup].(string)
	if !ok {
		return GroupPath{}, refuse(CodeMalformed, "foc/group must be a string")
	}
	return ParseGroupPath(path)
}

func (l ClaimLabels) owner() (Address, bool, error) {
	v := l[labelOwner]
	if falsy(v) {
		return Address{}, false, nil
	}
	text, _ := v.(string)
	address, ok := decodeAddress(text)
	if !ok {
		return Address{}, false, refuse(CodeMalformed, "foc/own must be an address")
	}
	return address, true, nil
}

func (l ClaimLabels) salt() (Salt, error) {
	text, ok := l[labelSalt].(string)
	if !ok {
		return Salt{}, refuse(CodeMalformed, "foc/salt must be a string")
	}
	return ParseSalt(text)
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
