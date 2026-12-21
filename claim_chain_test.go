package keysmith

import (
	"bytes"
	"errors"
	"testing"
	"time"
)

func assertClaimFailure(t *testing.T, err error, code Code, index int) {
	t.Helper()
	assertRefused(t, err, code)
	var e *Error
	if !errors.As(err, &e) || e.LinkIndex == nil || *e.LinkIndex != index {
		t.Fatalf("expected error at link %d, got %v", index, err)
	}
}

func TestRootClaimAndExpiry(t *testing.T) {
	signer, ref := owner(t)
	root := ownerKey(t)
	defer root.Destroy()
	var v claimVectors
	readClaimVectors(t, &v)
	recipient := v.wallet(t, "A")
	bearer := addressOf(recipient.key.PubKey())
	now := time.Unix(v.Now, 0)
	opts := RootClaimOptions{
		ClaimSpec: ClaimSpec{Bearer: bearer, MaxDepth: 1, Now: now},
		ChainID:   v.ChainID,
		Expires:   now.Add(time.Hour),
	}
	_, _, err := root.IssueClaim(t.Context(), recipient, opts)
	assertClaimFailure(t, err, CodeWrongSigner, 0)
	chain, held, err := root.IssueClaim(t.Context(), signer, opts)
	if err != nil {
		t.Fatal(err)
	}
	defer held.Destroy()
	claim, err := chain.Verify(opts.Expires.Add(time.Minute), nil)
	if err != nil || claim.Descriptor != root.Descriptor() || claim.Bearer != bearer ||
		claim.ChainID != opts.ChainID || !claim.Expires.Equal(opts.Expires) ||
		claim.GroupKeyCommitment != root.Commitment() || claim.KeyCommitment != root.Commitment() {
		t.Fatalf("root verification at the clock skew limit: %v", err)
	}
	_, err = chain.Verify(opts.Expires.Add(61*time.Second), nil)
	assertRefused(t, err, CodeExpired)

	opts.Now = opts.Expires
	_, _, err = root.IssueClaim(t.Context(), signer, opts)
	assertRefused(t, err, CodeExpired)
	_, _, err = held.Delegate(t.Context(), recipient, chain, ClaimSpec{Bearer: ref.Owner, Now: opts.Now})
	assertRefused(t, err, CodeExpired)

	chain.GroupKeyCommitment[0] ^= 1
	_, err = chain.Verify(now, nil)
	assertClaimFailure(t, err, CodeCommitmentMismatch, 0)
}

func TestClaimBoundsBeforeSigning(t *testing.T) {
	wallet, ref := owner(t)
	root := ownerKey(t)
	defer root.Destroy()
	now := time.Unix(2, 0)
	for _, opts := range []RootClaimOptions{
		{ChainID: maxSafeInteger + 1, Expires: now.Add(time.Hour)},
		{Expires: time.Unix(maxSafeInteger+1, 0)},
		{Expires: time.Unix(-1, 0)},
	} {
		opts.Now = now
		opts.Bearer = ref.Owner
		_, _, err := root.IssueClaim(t.Context(), wallet, opts)
		assertRefused(t, err, CodeMalformed)
	}
	if wallet.calls != 0 {
		t.Fatal("invalid inputs reached the signer")
	}
}

func TestDelegateGroupAndPiece(t *testing.T) {
	signer, ref := owner(t)
	root := ownerKey(t)
	defer root.Destroy()
	var v claimVectors
	readClaimVectors(t, &v)
	recipient := v.wallet(t, "A")
	bearer := addressOf(recipient.key.PubKey())
	now := time.Unix(v.Now, 0)
	parent, team, err := root.IssueClaim(t.Context(), signer, RootClaimOptions{
		ClaimSpec: ClaimSpec{Node: GroupNode(mustGroup(t, "team")), Bearer: bearer, MaxDepth: 2, Now: now},
		ChainID:   v.ChainID,
		Expires:   now.Add(time.Hour),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer team.Destroy()
	spec := ClaimSpec{
		Node: GroupNode(mustGroup(t, "team/a")), Bearer: ref.Owner,
		MaxDepth: 1, Now: now, PieceCID: []byte{7},
	}
	_, _, err = team.Delegate(t.Context(), signer, parent, spec)
	assertClaimFailure(t, err, CodeWrongSigner, 1)
	for _, bad := range []ClaimSpec{
		{Node: GroupNode(mustGroup(t, "teammate")), Bearer: ref.Owner, Now: now},
		{Node: spec.Node, MaxDepth: 2, Bearer: ref.Owner, Now: now},
	} {
		_, _, err = team.Delegate(t.Context(), recipient, parent, bad)
		assertClaimFailure(t, err, CodeWidens, 1)
	}
	wrong, err := NewHeldKey(team.Descriptor(), make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	defer wrong.Destroy()
	_, _, err = wrong.Delegate(t.Context(), recipient, parent, spec)
	assertClaimFailure(t, err, CodeCommitmentMismatch, 0)

	groups, child, err := team.Delegate(t.Context(), recipient, parent, spec)
	if err != nil {
		t.Fatal(err)
	}
	defer child.Destroy()
	if claim, err := groups.Verify(now, nil); err != nil || claim.Node != spec.Node || claim.Bearer != ref.Owner {
		t.Fatalf("subgroup verification: %v", err)
	}
	want, labels, err := root.NewPiece(mustGroup(t, "team/a/docs"))
	if err != nil {
		t.Fatal(err)
	}
	defer clear(want)
	piece := ClaimSpec{Node: PieceNode(labels.Salt), Bearer: bearer, Now: now}
	_, _, err = child.Delegate(t.Context(), signer, groups, piece)
	assertClaimFailure(t, err, CodeNeedsPieceLabels, 2)
	piece.Piece = labels.ClaimLabels()
	chain, key, err := child.Delegate(t.Context(), signer, groups, piece)
	if err != nil {
		t.Fatal(err)
	}
	defer key.Destroy()
	got, err := key.OpenPiece(labels)
	defer clear(got)
	if err != nil || !bytes.Equal(got, want) {
		t.Fatalf("delegated piece key differs from the owner's: %v", err)
	}
	claim, err := chain.Verify(now, piece.Piece)
	if err != nil || claim.Descriptor != key.Descriptor() || claim.Bearer != bearer {
		t.Fatalf("piece verification: %v", err)
	}
	_, _, err = key.Delegate(t.Context(), recipient, chain, piece)
	assertClaimFailure(t, err, CodeWidens, 3)
	_, err = chain.Verify(now, nil)
	assertClaimFailure(t, err, CodeNeedsPieceLabels, 2)
	other := labels
	other.Group = mustGroup(t, "team/ab")
	_, err = chain.Verify(now, other.ClaimLabels())
	assertClaimFailure(t, err, CodeWidens, 2)
	other = labels
	other.Salt[0] ^= 1
	_, err = chain.Verify(now, other.ClaimLabels())
	assertClaimFailure(t, err, CodePieceMismatch, 2)

	if len(chain.Links) != 3 || !bytes.Equal(chain.Links[1].PieceCID, []byte{7}) {
		t.Fatal("delegate did not preserve the parent locator")
	}
	chain.Links[1].PieceCID[0]++
	if _, err := chain.Verify(now, piece.Piece); err != nil {
		t.Fatalf("unsigned locator changed validity: %v", err)
	}
	chain.Links[1].Bearer = bearer
	_, err = chain.Verify(now, piece.Piece)
	assertClaimFailure(t, err, CodeWrongSigner, 1)
	if len(parent.Links) != 1 || len(groups.Links) != 2 ||
		groups.Links[1].Bearer != ref.Owner || !bytes.Equal(groups.Links[1].PieceCID, []byte{7}) {
		t.Fatal("delegation changed a parent chain")
	}
}

func TestClaimChainLimit(t *testing.T) {
	signer, ref := owner(t)
	k := ownerKey(t)
	defer k.Destroy()
	now := time.Unix(1700000000, 0)
	spec := ClaimSpec{Bearer: ref.Owner, MaxDepth: MaxChainLength, Now: now}
	chain, held, err := k.IssueClaim(t.Context(), signer, RootClaimOptions{ClaimSpec: spec, ChainID: 314, Expires: now.Add(time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	defer held.Destroy()
	for i := 1; i < MaxChainLength; i++ {
		spec.MaxDepth--
		var next *HeldKey
		chain, next, err = held.Delegate(t.Context(), signer, chain, spec)
		if err != nil {
			t.Fatal(err)
		}
		next.Destroy()
	}
	if _, err := chain.Verify(now, nil); err != nil {
		t.Fatal(err)
	}
	spec.MaxDepth = 0
	_, _, err = held.Delegate(t.Context(), signer, chain, spec)
	assertRefused(t, err, CodeMalformed)
}

func TestClaimPieceLabelOrder(t *testing.T) {
	signer, ref := owner(t)
	k := ownerKey(t)
	defer k.Destroy()
	labels := NewPieceLabels(ref, Salt{1}, GroupPath{}).ClaimLabels()
	opts := RootClaimOptions{ClaimSpec: ClaimSpec{Node: PieceNode(Salt{2}), Bearer: ref.Owner, Piece: labels, Now: time.Unix(100, 0)}, ChainID: 314, Expires: time.Unix(200, 0)}
	labels[labelOwner] = (Address{}).String()
	labels[labelGroup] = "INVALID"
	_, _, err := k.IssueClaim(t.Context(), signer, opts)
	assertRefused(t, err, CodeNotCovered)
	labels[labelOwner] = ref.Owner.String()
	_, _, err = k.IssueClaim(t.Context(), signer, opts)
	assertRefused(t, err, CodePieceMismatch)
	if signer.calls != 0 {
		t.Fatal("invalid labels prompted a signature")
	}
}
