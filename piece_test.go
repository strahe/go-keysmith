package keysmith

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"maps"
	"reflect"
	"testing"
)

type pieceVector struct {
	Metadata map[string]any `json:"metadata"`
	Key      string         `json:"key"`
}

func TestDerivePieceKey(t *testing.T) {
	var root groupKeyVector
	var piece pieceVector
	vector(t, "groupKey", &root)
	vector(t, "piece", &piece)
	labels, err := ParsePieceLabels(piece.Metadata)
	if err != nil {
		t.Fatal(err)
	}
	node, err := groupNode(unhex(t, root.GroupKey), labels.Group)
	if err != nil {
		t.Fatal(err)
	}
	key, err := DerivePieceKey(node, labels.Salt[:])
	if err != nil || !bytes.Equal(key, unhex(t, piece.Key)) {
		t.Fatalf("deriving directly from the group key failed: %v", err)
	}
	for _, salt := range [][]byte{{1}, make([]byte, 17)} {
		if _, err := DerivePieceKey(node, salt); err != nil {
			t.Fatalf("deriving with %d bytes of salt: %v", len(salt), err)
		}
	}
	_, err = DerivePieceKey(node, nil)
	assertRefused(t, err, CodeMalformed)
	for _, size := range []int{31, 33} {
		_, err = DerivePieceKey(make([]byte, size), labels.Salt[:])
		assertRefused(t, err, CodeMalformed)
	}
}

func TestOpenPieceVector(t *testing.T) {
	var want pieceVector
	vector(t, "piece", &want)
	key := ownerKey(t)

	labels, err := ParsePieceLabels(want.Metadata)
	if err != nil {
		t.Fatal(err)
	}
	piece, err := key.OpenPiece(labels)
	if err != nil {
		t.Fatal(err)
	}
	if got := "0x" + hex.EncodeToString(piece); got != want.Key {
		t.Fatalf("piece key %s, want %s", got, want.Key)
	}

	written := maps.Clone(want.Metadata)
	written[labelVersion] = int64(2)
	if got := labels.AppMetadata(); !reflect.DeepEqual(got, written) {
		t.Fatalf("AppMetadata() = %#v, want %#v", got, written)
	}

	// Upstream has no vector for a piece outside any group. This key is
	// HKDF-SHA256 of the vector group key with the info
	// "foc/acl/piece/v2" + the vector salt, computed independently.
	const ungrouped = "0xf8ae2606fac21b1f39d3b9f55590ac7cbbe5e9b2fc05a8117472732bb00b97d5"
	labels.Group = GroupPath{}
	piece, err = key.OpenPiece(labels)
	if err != nil {
		t.Fatal(err)
	}
	if got := "0x" + hex.EncodeToString(piece); got != ungrouped {
		t.Fatalf("piece key without a group %s, want %s", got, ungrouped)
	}
}

func TestNewPieceCanBeOpenedFromItsLabels(t *testing.T) {
	key := ownerKey(t)
	for _, group := range []GroupPath{{}, mustGroup(t, "admin/finance")} {
		piece, labels, err := key.NewPiece(group)
		if err != nil {
			t.Fatal(err)
		}
		if len(piece) != keySize {
			t.Fatalf("piece key is %d bytes", len(piece))
		}
		metadata := labels.AppMetadata()
		if labels.Owner != key.Ref().Owner || metadata[labelOwner] != key.Ref().Owner.String() {
			t.Fatalf("a new piece is labelled with owner %v", metadata[labelOwner])
		}
		if labels.GroupKeyID != key.Ref().GroupKeyID || labels.Group != group {
			t.Fatalf("a new piece is labelled %+v", labels)
		}
		if _, hasGroup := metadata[labelGroup]; hasGroup == group.IsZero() {
			t.Fatalf("group %q: foc/group present is %t", group, hasGroup)
		}
		read, err := ParsePieceLabels(metadata)
		if err != nil {
			t.Fatal(err)
		}
		if read != labels {
			t.Fatalf("labels read back as %+v, want %+v", read, labels)
		}
		reopened, err := key.OpenPiece(read)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(reopened, piece) {
			t.Fatal("the reopened piece key differs")
		}

		again, others, err := key.NewPiece(group)
		if err != nil {
			t.Fatal(err)
		}
		if others.Salt == labels.Salt || bytes.Equal(again, piece) {
			t.Fatal("two new pieces share a salt or a key")
		}
	}
}

func TestOpenPieceChecksGroupKeyAndOwner(t *testing.T) {
	key := ownerKey(t)
	piece, labels, err := key.NewPiece(GroupPath{})
	if err != nil {
		t.Fatal(err)
	}

	otherKey := labels
	otherKey.GroupKeyID = NewGroupKeyID()
	_, err = key.OpenPiece(otherKey)
	assertRefused(t, err, CodeNotCovered)

	otherOwner := labels
	otherOwner.Owner[0] ^= 1
	_, err = key.OpenPiece(otherOwner)
	assertRefused(t, err, CodeNotCovered)

	ungated := labels
	ungated.Owner = Address{}
	if _, has := ungated.AppMetadata()[labelOwner]; has {
		t.Fatal("labels without an owner wrote foc/own")
	}
	reopened, err := key.OpenPiece(ungated)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(reopened, piece) {
		t.Fatal("the piece key depends on foc/own")
	}
}

func TestExplicitZeroOwner(t *testing.T) {
	var want pieceVector
	vector(t, "piece", &want)
	key := ownerKey(t)
	const zero = "0x0000000000000000000000000000000000000000"
	want.Metadata[labelOwner] = zero
	labels, err := ParsePieceLabels(want.Metadata)
	if err != nil {
		t.Fatal(err)
	}
	if !labels.HasOwner() || labels.Owner != (Address{}) || labels.AppMetadata()[labelOwner] != zero {
		t.Fatal("explicit zero owner lost")
	}
	encoded, err := json.Marshal(labels)
	if err != nil {
		t.Fatal(err)
	}
	var read PieceLabels
	if err := json.Unmarshal(encoded, &read); err != nil || read != labels {
		t.Fatalf("explicit zero owner changed during JSON round trip: %v", err)
	}

	_, err = key.OpenPiece(read)
	assertRefused(t, err, CodeNotCovered)
	recovered, err := key.OpenPieceWithLegacyZeroOwner(read)
	if err != nil || !bytes.Equal(recovered, unhex(t, want.Key)) {
		t.Fatalf("legacy recovery failed: %v", err)
	}
	other := read
	other.GroupKeyID[0] ^= 1
	_, err = key.OpenPieceWithLegacyZeroOwner(other)
	assertRefused(t, err, CodeNotCovered)
	other = read
	other.Owner[0] = 1
	_, err = key.OpenPieceWithLegacyZeroOwner(other)
	assertRefused(t, err, CodeNotCovered)
}
