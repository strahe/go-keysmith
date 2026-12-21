package keysmith

import (
	"bytes"
	"errors"
	"testing"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"
)

func recipientKeys(t *testing.T) ([]byte, []byte) {
	t.Helper()
	var who struct{ PrivateKey, PublicKey string }
	vector(t, "recipient", &who)
	return unhex(t, who.PrivateKey), unhex(t, who.PublicKey)
}

func TestGrantRecipientVectors(t *testing.T) {
	private, public := recipientKeys(t)
	got, err := AgreementPublicKey(private)
	if err != nil || !bytes.Equal(got, public) {
		t.Fatalf("agreement key mismatch: %v", err)
	}
	var piece pieceVector
	vector(t, "piece", &piece)
	l, err := ParsePieceLabels(piece.Metadata)
	if err != nil {
		t.Fatal(err)
	}
	for _, section := range []string{"grant", "pieceGrant"} {
		var v struct{ CBOR string }
		vector(t, section, &v)
		h, err := Unwrap(private, unhex(t, v.CBOR))
		if err != nil {
			t.Fatalf("%s: %v", section, err)
		}
		got, err := h.OpenPiece(l)
		h.Destroy()
		if err != nil || !bytes.Equal(got, unhex(t, piece.Key)) {
			t.Fatalf("%s: wrong piece key: %v", section, err)
		}
	}
}

func TestGrantSharing(t *testing.T) {
	private, public := recipientKeys(t)
	pk, err := secp256k1.ParsePubKey(public)
	if err != nil {
		t.Fatal(err)
	}
	root := ownerKey(t)
	defer root.Destroy()
	group, err := root.DeriveGroup(mustGroup(t, "team"))
	if err != nil {
		t.Fatal(err)
	}
	defer group.Destroy()
	key, labels, err := group.NewPiece(GroupPath{})
	if err != nil {
		t.Fatal(err)
	}
	single, err := NewHeldKey(Descriptor{Ref: root.Ref(), Node: PieceNode(labels.Salt)}, key)
	if err != nil {
		t.Fatal(err)
	}
	defer single.Destroy()
	for _, sender := range []*HeldKey{root.Holding(), group, single} {
		grant, err := sender.WrapTo(pk.SerializeCompressed())
		if err != nil {
			t.Fatal(err)
		}
		grant.Info = map[string]any{"dataSetId": "other"}
		recipient, err := grant.Unwrap(private)
		if err != nil {
			t.Fatal(err)
		}
		got, err := recipient.OpenPiece(labels)
		recipient.Destroy()
		if err != nil || !bytes.Equal(got, key) {
			t.Fatalf("recipient: %v", err)
		}

		bad := grant
		bad.Ref.GroupKeyID[0] ^= 1
		_, err = bad.Unwrap(private)
		assertRefused(t, err, CodeUnwrapFailed)
		bad = grant
		bad.Ciphertext[0] ^= 1
		_, err = bad.Unwrap(private)
		assertRefused(t, err, CodeUnwrapFailed)
		owner, _ := owner(t)
		_, err = grant.Unwrap(owner.key.Serialize())
		assertRefused(t, err, CodeUnwrapFailed)
	}
	single.Destroy()
	if _, err := single.WrapTo(public); !errors.Is(err, ErrKeyDestroyed) {
		t.Fatal(err)
	}
}

func TestAgreementKeyValidation(t *testing.T) {
	_, public := recipientKeys(t)
	for _, input := range [][]byte{nil, make([]byte, 32), public, bytes.Repeat([]byte{255}, 32)} {
		_, err := AgreementPublicKey(input)
		assertRefused(t, err, CodeMalformed)
	}
	held := ownerKey(t).Holding()
	for _, input := range [][]byte{nil, make([]byte, 33), public[:64], append([]byte{6}, public[1:]...)} {
		_, err := held.WrapTo(input)
		assertRefused(t, err, CodeMalformed)
	}
}
