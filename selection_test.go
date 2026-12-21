package keysmith

import (
	"strings"
	"testing"
	"time"
)

func TestNodeReaches(t *testing.T) {
	salt := Salt{0xfa}
	group := GroupNode(mustGroup(t, "team/a"))
	piece := PieceNode(salt)
	for _, tc := range []struct {
		name   string
		node   Node
		labels ClaimLabels
		want   bool
		code   Code
	}{
		{"root", Node{}, ClaimLabels{labelGroup: "Bad", labelSalt: nil}, true, ""},
		{"exact group", group, ClaimLabels{labelGroup: "team/a"}, true, ""},
		{"child group", group, ClaimLabels{labelGroup: "team/a/notes", labelSalt: false}, true, ""},
		{"adjacent group", group, ClaimLabels{labelGroup: "team/ab"}, false, ""},
		{"outside group", group, nil, false, ""},
		{"bad path", group, ClaimLabels{labelGroup: "Bad"}, false, CodeBadGroup},
		{"piece", piece, ClaimLabels{labelSalt: strings.ToUpper(salt.String()), labelGroup: "Bad"}, true, ""},
		{"another piece", piece, ClaimLabels{labelSalt: (Salt{}).String()}, false, ""},
		{"missing salt", piece, nil, false, CodeMalformed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := tc.node.Reaches(tc.labels)
			if tc.code != "" {
				assertRefused(t, err, tc.code)
			} else if err != nil || got != tc.want {
				t.Fatalf("Reaches = %t, %v, want %t", got, err, tc.want)
			}
		})
	}
}

func TestPickGrantNarrowestLive(t *testing.T) {
	ref := GroupKeyRef{Owner: Address{1}, GroupKeyID: GroupKeyID{2}}
	at := time.Unix(100, 0)
	grant := func(node Node, expiry int64) VerifiedClaim {
		return VerifiedClaim{Descriptor: NewDescriptor(ref, node), ChainID: 314, Expires: time.Unix(expiry, 0)}
	}
	team := mustGroup(t, "team")
	alice := mustGroup(t, "team/alice")
	target := mustGroup(t, "team/alice/notes")
	piece := PieceNode(Salt{})
	otherNetwork, otherID, otherOwner := grant(piece, 500), grant(piece, 500), grant(piece, 500)
	otherNetwork.ChainID++
	otherID.Ref.GroupKeyID[0]++
	otherOwner.Ref.Owner[0]++
	grants := []VerifiedClaim{
		grant(Node{}, 300), grant(GroupNode(team), 200), grant(GroupNode(alice), 102),
		grant(GroupNode(alice), 104), grant(piece, 101), grant(GroupNode(alice), 104),
		otherNetwork, otherID, otherOwner, grant(piece, at.Unix()),
	}
	pick := func(claims []VerifiedClaim, target GrantTarget, want int) {
		t.Helper()
		got, err := PickGrant(claims, target, 314, at)
		if err != nil || got != want {
			t.Fatalf("PickGrant = %d, %v, want index %d", got, err, want)
		}
	}
	exact := PieceTarget(NewPieceLabels(ref, Salt{}, target).ClaimLabels(), nil)
	pick(grants, exact, 4)
	pick(grants, PieceTarget(NewPieceLabels(ref, Salt{1}, target).ClaimLabels(), nil), 3)
	pick(grants, GroupTarget(ref, target), 3)
	pick(grants, GroupTarget(ref, team), 1)
	pick(grants, GroupTarget(ref, GroupPath{}), 0)
	pick(grants[2:], GroupTarget(ref, team), -1)
	pick(grants[6:], exact, -1)
}

func TestPickGrantOwner(t *testing.T) {
	ref := GroupKeyRef{Owner: Address{1}}
	at := time.Unix(100, 0)
	labels := NewPieceLabels(ref, Salt{}, GroupPath{}).ClaimLabels()
	grants := []VerifiedClaim{
		{Descriptor: NewDescriptor(GroupKeyRef{}, PieceNode(Salt{})), Expires: time.Unix(200, 0)},
		{Descriptor: NewDescriptor(ref, Node{}), Expires: time.Unix(200, 0)},
	}
	check := func(owner *Address, want int, code Code) {
		t.Helper()
		got, err := PickGrant(grants, PieceTarget(labels, owner), 0, at)
		if code != "" {
			assertRefused(t, err, code)
		} else if err != nil || got != want {
			t.Fatalf("PickGrant = %d, %v, want index %d", got, err, want)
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

func TestPickGrantValidatesTargetWithoutGrants(t *testing.T) {
	raw := NewPieceLabels(GroupKeyRef{}, Salt{}, GroupPath{}).ClaimLabels()
	at := time.Unix(100, 0)
	check := func(id uint64, now time.Time, code Code) {
		t.Helper()
		if got, err := PickGrant(nil, PieceTarget(raw, nil), id, now); got != -1 {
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
