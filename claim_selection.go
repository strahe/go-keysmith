package keysmith

import (
	"maps"
	"strings"
	"time"
)

// ClaimTarget identifies the piece or group for [PickClaim]. Construct it
// with [PieceTarget] or [GroupTarget].
type ClaimTarget struct {
	ref     GroupKeyRef
	group   GroupPath
	isGroup bool
	labels  ClaimLabels
	pinned  bool
}

// PieceTarget selects a piece. If the labels omit the owner, owner must
// identify the expected wallet. If both name an owner, they must agree.
func PieceTarget(labels ClaimLabels, owner *Address) ClaimTarget {
	t := ClaimTarget{labels: maps.Clone(labels)}
	if owner != nil {
		t.ref.Owner = *owner
		t.pinned = true
	}
	return t
}

// GroupTarget selects a group under ref. The zero path selects the root.
func GroupTarget(ref GroupKeyRef, group GroupPath) ClaimTarget {
	return ClaimTarget{ref: ref, group: group, isGroup: true}
}

func (t ClaimTarget) resolve() (GroupKeyRef, GroupPath, *Salt, error) {
	if t.isGroup {
		return t.ref, t.group, nil, nil
	}
	owner, named, err := t.labels.owner()
	if err != nil {
		return GroupKeyRef{}, GroupPath{}, nil, err
	}
	if !named && !t.pinned {
		return GroupKeyRef{}, GroupPath{}, nil, refuse(CodeMalformed, "a piece without foc/own needs an expected owner")
	}
	if named {
		if t.pinned && owner != t.ref.Owner {
			return GroupKeyRef{}, GroupPath{}, nil, refuse(CodeMalformed, "the expected owner does not match foc/own")
		}
		t.ref.Owner = owner
	}
	if t.ref.GroupKeyID, err = t.labels.id(); err != nil {
		return GroupKeyRef{}, GroupPath{}, nil, err
	}
	salt, err := t.labels.salt()
	if err != nil {
		return GroupKeyRef{}, GroupPath{}, nil, err
	}
	group, err := t.labels.group()
	if err != nil {
		return GroupKeyRef{}, GroupPath{}, nil, err
	}
	return t.ref, group, &salt, nil
}

// PickClaim returns the index of the narrowest live claim covering target
// on chainID, or -1 and nil if none does. A matching piece takes precedence
// over every group, then deeper groups win. Ties favor the latest expiry.
// A zero now uses the system clock.
func PickClaim(claims []VerifiedClaim, target ClaimTarget, chainID uint64, now time.Time) (int, error) {
	if err := validateChainID(chainID); err != nil {
		return -1, err
	}
	at, err := nowSeconds(now)
	if err != nil {
		return -1, err
	}
	ref, group, salt, err := target.resolve()
	if err != nil {
		return -1, err
	}

	best, bestRank := -1, -1
	for i := range claims {
		c := &claims[i]
		if c.ChainID != chainID || c.Ref != ref || c.Expires.Unix() <= at {
			continue
		}
		if !c.Node.covers(group, salt) {
			continue
		}
		rank := c.Node.rank()
		if rank > bestRank || rank == bestRank && c.Expires.Unix() > claims[best].Expires.Unix() {
			best, bestRank = i, rank
		}
	}
	return best, nil
}

func (n Node) rank() int {
	switch {
	case n.IsRoot():
		return 0
	case n.piece:
		return MaxGroupDepth + 1
	default:
		return 1 + strings.Count(n.group.path, "/")
	}
}
