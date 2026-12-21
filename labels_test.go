package keysmith

import (
	"bytes"
	"testing"
)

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

func TestNewPieceLabelsPreservesZeroOwner(t *testing.T) {
	ref := GroupKeyRef{GroupKeyID: NewGroupKeyID()}
	salt := NewSalt()
	labels := NewPieceLabels(ref, salt, GroupPath{})
	raw := labels.ClaimLabels()
	if !labels.HasOwner() || raw[labelOwner] != ref.Owner.String() || raw[labelSalt] != salt.String() {
		t.Fatal("new labels lost the zero owner or changed the supplied salt")
	}
	if got, err := raw.asPieceLabels(); err != nil || got != labels {
		t.Fatalf("claim labels failed to round trip: %v", err)
	}
	for _, empty := range []any{nil, "", false, 0} {
		raw[labelOwner] = empty
		if _, present, err := raw.owner(); err != nil || present {
			t.Fatalf("unexpected owner for %v: %v", empty, err)
		}
	}
}

func TestClaimLabelVersion(t *testing.T) {
	labels := NewPieceLabels(GroupKeyRef{Owner: Address{1}}, NewSalt(), mustGroup(t, "team"))
	raw := labels.ClaimLabels()
	for _, version := range []any{"2", nil} {
		if version == nil {
			delete(raw, labelVersion)
		} else {
			raw[labelVersion] = version
		}
		got, err := raw.asPieceLabels()
		if err != nil || got != labels {
			t.Fatalf("claim version %v: %v", version, err)
		}
		_, err = ParsePieceLabels(raw)
		assertRefused(t, err, CodeMalformed)
	}
	for _, version := range []any{1, "1", 3, "3", nil} {
		raw[labelVersion] = version
		want := CodeMalformed
		if version == 1 || version == "1" {
			want = CodeFormat1
		}
		_, err := raw.asPieceLabels()
		assertRefused(t, err, want)
	}
	_, err := (ClaimLabels{format1GroupKey: "legacy"}).id()
	assertRefused(t, err, CodeFormat1)
}

func TestClaimLabelChecksReadOnlyRequiredFields(t *testing.T) {
	id := NewGroupKeyID()
	raw := ClaimLabels{labelGroupKey: id.String(), labelGroup: "Bad", labelSalt: "0x01"}
	if _, present, err := raw.owner(); err != nil || present {
		t.Fatalf("expected an absent owner: %v", err)
	}
	if got, err := raw.id(); err != nil || got != id {
		t.Fatalf("reading the group key id failed: %v", err)
	}
	_, err := raw.salt()
	assertRefused(t, err, CodeMalformed)
	_, err = raw.asPieceLabels()
	assertRefused(t, err, CodeBadGroup)
}
