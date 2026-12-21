package keysmith

import (
	"bytes"
	"errors"
	"fmt"
	"testing"
)

func TestHeldGroup(t *testing.T) {
	root := ownerKey(t)
	path := mustGroup(t, "team/a")
	held, err := root.DeriveGroup(path)
	if err != nil {
		t.Fatal(err)
	}
	defer held.Destroy()
	for _, target := range []GroupPath{{}, path, mustGroup(t, "team/a/docs")} {
		key, labels, err := held.NewPiece(target)
		if err != nil {
			t.Fatal(err)
		}
		wantGroup := target
		if target.IsZero() {
			wantGroup = path
		}
		if labels.Group != wantGroup {
			t.Fatal("incorrect group on new piece")
		}
		child, err := held.WriteTarget(target)
		if err != nil {
			t.Fatal(err)
		}
		for _, opener := range []*HeldKey{root.Holding(), held, child} {
			got, err := opener.Resolver()(labels.AppMetadata())
			if err != nil || !bytes.Equal(got, key) {
				t.Fatalf("resolve: %v", err)
			}
		}
		child.Destroy()
	}
	for _, other := range []string{"team", "team/ab", "archive"} {
		target := mustGroup(t, other)
		_, labels, err := root.NewPiece(target)
		if err != nil {
			t.Fatal(err)
		}
		_, err = held.OpenPiece(labels)
		assertRefused(t, err, CodeNotCovered)
		_, err = held.WriteTarget(target)
		assertRefused(t, err, CodeNotCovered)
		_, _, err = held.NewPiece(target)
		assertRefused(t, err, CodeNotCovered)
	}
}

func TestHeldPiece(t *testing.T) {
	root := ownerKey(t)
	key, l, err := root.NewPiece(GroupPath{})
	if err != nil {
		t.Fatal(err)
	}
	h, err := NewHeldKey(Descriptor{Ref: root.Ref(), Node: PieceNode(l.Salt)}, key)
	if err != nil {
		t.Fatal(err)
	}
	want := bytes.Clone(key)
	clear(key)
	got, err := h.OpenPiece(l)
	if err != nil || !bytes.Equal(got, want) {
		t.Fatalf("read held piece: %v", err)
	}
	clear(got)
	_, _, err = h.NewPiece(GroupPath{})
	assertRefused(t, err, CodeNotCovered)
	_, err = h.WriteTarget(GroupPath{})
	assertRefused(t, err, CodeNotCovered)
	other := l
	other.Salt[0] ^= 1
	_, err = h.OpenPiece(other)
	assertRefused(t, err, CodePieceMismatch)
	l.Owner[0] ^= 1
	_, err = h.OpenPiece(l)
	assertRefused(t, err, CodeNotCovered)
	if fmt.Sprintf("%#v", *h) != "HeldKey(redacted)" {
		t.Fatal("unredacted holding")
	}
	raw, err := h.KeyBytes()
	if err != nil || !bytes.Equal(raw, want) {
		t.Fatal("underlying key changed")
	}
	h.Destroy()
	if _, err := h.KeyBytes(); !errors.Is(err, ErrKeyDestroyed) {
		t.Fatalf("after destroy: %v", err)
	}
}

func TestHoldingLifetime(t *testing.T) {
	root := ownerKey(t)
	view := root.Holding()
	independent, err := view.WriteTarget(GroupPath{})
	if err != nil {
		t.Fatal(err)
	}
	view.Destroy()
	if _, _, err := root.NewPiece(GroupPath{}); !errors.Is(err, ErrKeyDestroyed) {
		t.Fatalf("root after destroy: %v", err)
	}
	c, err := independent.Commitment()
	if err != nil || c != root.Commitment() {
		t.Fatal("independent child changed")
	}
}
