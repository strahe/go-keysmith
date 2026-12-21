package keysmith

import (
	"bytes"
	"slices"
	"testing"
	"time"
)

func deliveryFor(t *testing.T, chain ClaimChain, key *HeldKey, wallet *walletSigner) []byte {
	t.Helper()
	public, err := AgreementPublicKey(wallet.key.Serialize())
	if err != nil {
		t.Fatal(err)
	}
	grant, err := key.WrapTo(public)
	if err != nil {
		t.Fatal(err)
	}
	data, err := (Delivery{Chain: chain, Grant: grant}).MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestDeliveryGroupToPiece(t *testing.T) {
	var v claimVectors
	readClaimVectors(t, &v)
	now := time.Unix(v.Now, 0)
	issuer, ref := owner(t)
	root := ownerKey(t)
	defer root.Destroy()
	a, b := v.wallet(t, "A"), v.wallet(t, "B")
	addrA, addrB := addressOf(a.key.PubKey()), addressOf(b.key.PubKey())

	team, group, err := root.IssueClaim(t.Context(), issuer, RootClaimOptions{
		ChainID: v.ChainID, Expires: time.Unix(v.RootExpires, 0),
		ClaimSpec: ClaimSpec{Node: GroupNode(mustGroup(t, "team")), Bearer: addrA, MaxDepth: 1, Now: now},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer group.Destroy()
	first := deliveryFor(t, team, group, a)
	info, err := InspectDelivery(addrA, first, now)
	if err != nil || len(info.UncheckedLinks) != 0 {
		t.Fatalf("unexpected group inspection: %v", err)
	}
	held, err := OpenDelivery(a.key.Serialize(), first, OpenOptions{Now: now})
	if err != nil {
		t.Fatal(err)
	}
	defer held.Key.Destroy()
	want, labels, err := root.NewPiece(mustGroup(t, "team/notes"))
	if err != nil {
		t.Fatal(err)
	}
	defer clear(want)
	cid := unhex(t, v.Digests[2].Message.PieceCID)
	chain, piece, err := held.Key.Delegate(t.Context(), a, held.Chain, ClaimSpec{
		Node: PieceNode(labels.Salt), Bearer: addrB, Now: now, PieceCID: cid, Piece: labels.ClaimLabels(),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer piece.Destroy()
	data := deliveryFor(t, chain, piece, b)

	// B has the delivery and CID but has not fetched the envelope yet.
	inspected, err := InspectDelivery(addrB, data, now)
	if err != nil || inspected.Expired || inspected.Owner != ref.Owner || !slices.Equal(inspected.UncheckedLinks, []int{1}) {
		t.Fatalf("expected link 1 to need labels: %v", err)
	}
	private := b.key.Serialize()
	_, err = OpenDelivery(private, data, OpenOptions{Now: now})
	assertClaimFailure(t, err, CodeNeedsPieceLabels, 1)
	header, err := inspected.Chain.AuthorizationHeader(t.Context(), b, cid, HeaderOptions{Now: now})
	if err != nil {
		t.Fatal(err)
	}
	presentation, _ := parseRequestHeader(t, header)
	verified, err := VerifyPresentation(presentation, VerifyOptions{
		ChainID: v.ChainID, PieceCID: cid, Now: now, Piece: labels.ClaimLabels(),
	})
	if err != nil || verified.Bearer != addrB || verified.Node != PieceNode(labels.Salt) {
		t.Fatalf("provider verification: %v", err)
	}

	opts := OpenOptions{Now: now, Piece: labels.ClaimLabels()}
	opened, err := OpenDelivery(private, data, opts)
	if err != nil {
		t.Fatal(err)
	}
	defer opened.Key.Destroy()
	got, err := opened.Key.Resolver()(labels.AppMetadata())
	defer clear(got)
	if err != nil || opened.Expired || opened.Claim != verified || !bytes.Equal(got, want) {
		t.Fatalf("recipient did not recover the owner's piece key: %v", err)
	}
	other := labels
	other.Group = mustGroup(t, "teams")
	_, err = OpenDelivery(private, data, OpenOptions{Now: now, Piece: other.ClaimLabels()})
	assertClaimFailure(t, err, CodeWidens, 1)
	other = labels
	other.Salt[0] ^= 1
	_, err = OpenDelivery(private, data, OpenOptions{Now: now, Piece: other.ClaimLabels()})
	assertClaimFailure(t, err, CodePieceMismatch, 1)
	_, err = InspectDelivery(addrA, data, now)
	assertRefused(t, err, CodeWrongBearer)
	_, err = OpenDelivery(a.key.Serialize(), data, opts)
	assertRefused(t, err, CodeWrongBearer)
}

func TestDeliveryExpiryAndCommitment(t *testing.T) {
	chain, b, check := requestExample(t)
	root := ownerKey(t)
	defer root.Destroy()
	group, err := root.DeriveGroup(mustGroup(t, "agent-memory"))
	if err != nil {
		t.Fatal(err)
	}
	defer group.Destroy()
	data := deliveryFor(t, chain, group, b)
	parsed, err := ParseDelivery(data)
	if err != nil {
		t.Fatal(err)
	}
	again, err := parsed.MarshalBinary()
	if err != nil || !bytes.Equal(again, data) {
		t.Fatalf("delivery did not round trip: %v", err)
	}
	parsed.Grant.Node = Node{}
	_, err = parsed.MarshalBinary()
	assertRefused(t, err, CodeMalformed)

	bearer := addressOf(b.key.PubKey())
	inspection, err := InspectDelivery(bearer, data, chain.Expires)
	if err != nil || !inspection.Expired {
		t.Fatalf("expected expired inspection: %v", err)
	}
	opened, err := OpenDelivery(b.key.Serialize(), data, OpenOptions{Now: chain.Expires})
	if err != nil {
		t.Fatal(err)
	}
	defer opened.Key.Destroy()
	commitment, err := opened.Key.Commitment()
	if err != nil || !opened.Expired || commitment != chain.Links[1].KeyCommitment {
		t.Fatalf("expired claim must still deliver its key: %v", err)
	}
	_, err = opened.Chain.AuthorizationHeader(t.Context(), b, check.PieceCID, HeaderOptions{Now: chain.Expires})
	assertRefused(t, err, CodeExpired)
	_, _, err = opened.Key.Delegate(t.Context(), b, opened.Chain, ClaimSpec{Now: chain.Expires})
	assertRefused(t, err, CodeExpired)

	wrong, err := NewHeldKey(group.Descriptor(), make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	defer wrong.Destroy()
	mismatched := deliveryFor(t, chain, wrong, b)
	opened, err = OpenDelivery(b.key.Serialize(), mismatched, OpenOptions{Now: check.Now})
	assertRefused(t, err, CodeCommitmentMismatch)
	if opened != nil {
		t.Fatal("returned a key with a mismatched commitment")
	}
}
