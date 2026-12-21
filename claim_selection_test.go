package keysmith

import (
	"testing"
	"time"
)

func TestPickClaimNarrowestLive(t *testing.T) {
	ref := GroupKeyRef{Owner: Address{1}, GroupKeyID: GroupKeyID{2}}
	at := time.Unix(100, 0)
	claim := func(node Node, expiry int64) VerifiedClaim {
		return VerifiedClaim{Descriptor: NewDescriptor(ref, node), ChainID: 314, Expires: time.Unix(expiry, 0)}
	}
	team := mustGroup(t, "team")
	alice := mustGroup(t, "team/alice")
	target := mustGroup(t, "team/alice/notes")
	piece := PieceNode(Salt{})
	otherNetwork, otherID, otherOwner := claim(piece, 500), claim(piece, 500), claim(piece, 500)
	otherNetwork.ChainID++
	otherID.Ref.GroupKeyID[0]++
	otherOwner.Ref.Owner[0]++
	claims := []VerifiedClaim{
		claim(Node{}, 300), claim(GroupNode(team), 200), claim(GroupNode(alice), 102),
		claim(GroupNode(alice), 104), claim(piece, 101), claim(GroupNode(alice), 104),
		otherNetwork, otherID, otherOwner, claim(piece, at.Unix()),
	}
	pick := func(candidates []VerifiedClaim, target ClaimTarget, want int) {
		t.Helper()
		got, err := PickClaim(candidates, target, 314, at)
		if err != nil || got != want {
			t.Fatalf("PickClaim = %d, %v, want index %d", got, err, want)
		}
	}
	exact := PieceTarget(NewPieceLabels(ref, Salt{}, target).ClaimLabels(), nil)
	pick(claims, exact, 4)
	pick(claims, PieceTarget(NewPieceLabels(ref, Salt{1}, target).ClaimLabels(), nil), 3)
	pick(claims, GroupTarget(ref, target), 3)
	pick(claims, GroupTarget(ref, team), 1)
	pick(claims, GroupTarget(ref, GroupPath{}), 0)
	pick(claims[2:], GroupTarget(ref, team), -1)
	pick(claims[6:], exact, -1)
}

func TestPickClaimOwner(t *testing.T) {
	ref := GroupKeyRef{Owner: Address{1}}
	at := time.Unix(100, 0)
	labels := NewPieceLabels(ref, Salt{}, GroupPath{}).ClaimLabels()
	claims := []VerifiedClaim{
		{Descriptor: NewDescriptor(GroupKeyRef{}, PieceNode(Salt{})), Expires: time.Unix(200, 0)},
		{Descriptor: NewDescriptor(ref, Node{}), Expires: time.Unix(200, 0)},
	}
	check := func(owner *Address, want int, code Code) {
		t.Helper()
		got, err := PickClaim(claims, PieceTarget(labels, owner), 0, at)
		if code != "" {
			assertRefused(t, err, code)
		} else if err != nil || got != want {
			t.Fatalf("PickClaim = %d, %v, want index %d", got, err, want)
		}
	}
	check(nil, 1, "")
	check(&ref.Owner, 1, "")
	check(&Address{}, -1, CodeMalformed)
	delete(labels, labelOwner)
	check(nil, -1, CodeMalformed)
	check(&ref.Owner, 1, "")
	labels[labelOwner] = (Address{}).String()
	check(nil, 0, "")
	check(&ref.Owner, -1, CodeMalformed)
}

func TestPickClaimValidatesTargetWithoutClaims(t *testing.T) {
	raw := NewPieceLabels(GroupKeyRef{}, Salt{}, GroupPath{}).ClaimLabels()
	at := time.Unix(100, 0)
	check := func(id uint64, now time.Time, code Code) {
		t.Helper()
		if got, err := PickClaim(nil, PieceTarget(raw, nil), id, now); got != -1 {
			t.Fatalf("unexpected index %d", got)
		} else {
			assertRefused(t, err, code)
		}
	}
	check(maxSafeInteger+1, at, CodeMalformed)
	check(1, time.Unix(-1, 0), CodeMalformed)
	raw[labelGroup] = "Bad"
	check(1, at, CodeBadGroup)
	delete(raw, labelSalt)
	check(1, at, CodeMalformed)
	raw[labelVersion] = 1
	check(1, at, CodeFormat1)
	raw[labelOwner] = 1
	check(1, at, CodeMalformed)
}
