package keysmith

import (
	"bytes"
	"context"
	"encoding/binary"
	"slices"
	"time"
)

// MaxChainLength includes the root.
const MaxChainLength = 8

const clockSkew = 60

// Claim is one signed delegation. PieceCID is an optional unsigned locator.
type Claim struct {
	Node          Node
	Bearer        Address
	MaxDepth      uint8
	KeyCommitment Commitment
	Signature     [65]byte
	PieceCID      []byte
}

// ClaimChain carries the owner's root claim and any subsequent delegations.
// Every link inherits the root's identity, network, commitment and expiry.
type ClaimChain struct {
	Ref                GroupKeyRef
	ChainID            uint64
	GroupKeyCommitment Commitment
	Expires            time.Time
	Links              []Claim
}

// ClaimSpec describes a node to grant, the intended reader and how many
// more delegations they can issue. A zero Now uses the system clock.
type ClaimSpec struct {
	Node     Node
	Bearer   Address
	MaxDepth uint8
	PieceCID []byte
	Piece    ClaimLabels
	Now      time.Time
}

// RootClaimOptions sets the network and expiration of the entire chain.
type RootClaimOptions struct {
	ClaimSpec
	ChainID uint64
	Expires time.Time
}

// VerifiedClaim describes the final authority in a verified chain.
type VerifiedClaim struct {
	Descriptor
	ChainID            uint64
	GroupKeyCommitment Commitment
	Expires            time.Time
	Bearer             Address
	KeyCommitment      Commitment
}

func validateChainID(id uint64) error {
	if id > maxSafeInteger {
		return refuse(CodeMalformed, "chain id exceeds the format limit")
	}
	return nil
}

func unixSeconds(t time.Time) (int64, error) {
	s := t.Unix()
	if s < 0 || s > maxSafeInteger {
		return 0, refuse(CodeMalformed, "invalid Unix timestamp")
	}
	return s, nil
}

func nowSeconds(now time.Time) (int64, error) {
	if now.IsZero() {
		now = time.Now()
	}
	return unixSeconds(now)
}

func (c ClaimChain) checkTime(now time.Time, skew int64) error {
	if err := validateChainID(c.ChainID); err != nil {
		return atLink(err, 0)
	}
	exp, err := unixSeconds(c.Expires)
	if err != nil {
		return atLink(err, 0)
	}
	sec, err := nowSeconds(now)
	if err != nil {
		return err
	}
	if exp < sec-skew || (skew == 0 && exp == sec) {
		return refuse(CodeExpired, "the claim has expired")
	}
	return nil
}

func (c ClaimChain) clone() ClaimChain {
	c.Links = slices.Clone(c.Links)
	for i := range c.Links {
		c.Links[i].PieceCID = bytes.Clone(c.Links[i].PieceCID)
	}
	return c
}

func uintField(name, typ string, v uint64) signField {
	f := signField{TypedField: TypedField{name, typ}, value: v}
	binary.BigEndian.PutUint64(f.word[24:], v)
	return f
}

func textField(name, v string) signField {
	return signField{TypedField: TypedField{name, "string"}, value: v, word: [32]byte(keccak256([]byte(v)))}
}

func (c ClaimChain) grantMessage(link Claim) SignRequest {
	return SignRequest{"ReadGrant", []signField{
		uintField("v", "uint8", 2),
		textField("node", link.Node.String()),
		addressField("owner", c.Ref.Owner),
		fixedField("groupKeyId", "bytes16", c.Ref.GroupKeyID[:]),
		addressField("bearer", link.Bearer),
		uintField("maxDepth", "uint8", uint64(link.MaxDepth)),
		uintField("chainId", "uint256", c.ChainID),
		fixedField("keyCommitment", "bytes16", link.KeyCommitment[:]),
		fixedField("groupKeyCommitment", "bytes16", c.GroupKeyCommitment[:]),
		uintField("expires", "uint64", uint64(c.Expires.Unix())),
	}}
}

// IssueClaim signs an owner's root and derives the independent node key to
// wrap for its bearer. Destroy that key when done.
func (k *GroupKey) IssueClaim(ctx context.Context, signer Signer, opts RootClaimOptions) (ClaimChain, *HeldKey, error) {
	c := ClaimChain{Ref: k.ref, ChainID: opts.ChainID, GroupKeyCommitment: k.commitment, Expires: opts.Expires.Truncate(time.Second)}
	return k.Holding().issue(ctx, signer, c, opts.ClaimSpec)
}

// Delegate signs a narrower link as the final bearer. The parent chain is
// unchanged. The returned node key belongs to the caller.
func (k *HeldKey) Delegate(ctx context.Context, signer Signer, parent ClaimChain, spec ClaimSpec) (ClaimChain, *HeldKey, error) {
	if len(parent.Links) == 0 || len(parent.Links) >= MaxChainLength {
		return ClaimChain{}, nil, refuse(CodeMalformed, "invalid chain length for delegation")
	}
	return k.issue(ctx, signer, parent.clone(), spec)
}

func (k *HeldKey) issue(ctx context.Context, signer Signer, c ClaimChain, spec ClaimSpec) (ClaimChain, *HeldKey, error) {
	if err := c.checkTime(spec.Now, 0); err != nil {
		return ClaimChain{}, nil, err
	}
	at := len(c.Links)
	link := Claim{Node: spec.Node, Bearer: spec.Bearer, MaxDepth: spec.MaxDepth, PieceCID: bytes.Clone(spec.PieceCID)}
	issuer := c.Ref.Owner
	if at > 0 {
		parent := c.Links[at-1]
		issuer = parent.Bearer
		commit, err := k.Commitment()
		if err != nil {
			return ClaimChain{}, nil, err
		}
		if commit != parent.KeyCommitment || k.desc.Ref != c.Ref || k.desc.Node != parent.Node {
			return ClaimChain{}, nil, atLink(refuse(CodeCommitmentMismatch, "the parent key does not match its claim"), at-1)
		}
		if err := checkStep(parent, link, spec.Piece, at, nil); err != nil {
			return ClaimChain{}, nil, err
		}
	}
	child, err := k.keyBelow(spec.Node, spec.Piece)
	if err != nil {
		return ClaimChain{}, nil, err
	}
	link.KeyCommitment, err = child.Commitment()
	if err == nil {
		link.Signature, err = signClaim(ctx, signer, c.grantMessage(link))
	}
	if err != nil {
		child.Destroy()
		return ClaimChain{}, nil, err
	}
	if err := c.verifyIssuer(link, issuer, at); err != nil {
		child.Destroy()
		return ClaimChain{}, nil, err
	}
	c.Links = append(c.Links, link)
	return c, child, nil
}

func (k *HeldKey) keyBelow(node Node, piece ClaimLabels) (*HeldKey, error) {
	salt, one := node.Salt()
	if !one {
		group, _ := node.Group()
		return k.WriteTarget(group)
	}
	if piece == nil {
		if k.desc.Node != node {
			return nil, refuse(CodeNeedsPieceLabels, "piece labels required to derive a piece key")
		}
		key, err := k.KeyBytes()
		if err != nil {
			return nil, err
		}
		return hold(k.desc, key), nil
	}
	owner, present, err := piece.owner()
	if err != nil {
		return nil, err
	}
	if present && owner != k.desc.Ref.Owner {
		return nil, refuse(CodeNotCovered, "piece owned by another wallet")
	}
	id, err := piece.id()
	if err != nil {
		return nil, err
	}
	if id != k.desc.Ref.GroupKeyID {
		return nil, refuse(CodeNotCovered, "piece belongs to another group key")
	}
	actual, err := piece.salt()
	if err != nil {
		return nil, err
	}
	if actual != salt {
		return nil, refuse(CodePieceMismatch, "the labels name a different piece")
	}
	group, err := piece.group()
	if err != nil {
		return nil, err
	}
	key, err := k.OpenPiece(NewPieceLabels(k.desc.Ref, actual, group))
	if err != nil {
		return nil, err
	}
	return hold(Descriptor{Ref: k.desc.Ref, Node: node}, key), nil
}

func (c ClaimChain) verifyIssuer(link Claim, issuer Address, i int) error {
	address, err := recoverClaim(c.grantMessage(link), link.Signature)
	if err != nil {
		return atLink(err, i)
	}
	if address != issuer {
		return atLink(refuse(CodeWrongSigner, "claim signed by the wrong issuer"), i)
	}
	return nil
}

func checkStep(parent, child Claim, piece ClaimLabels, i int, unchecked *[]int) error {
	widens := func() error { return atLink(refuse(CodeWidens, "the delegation exceeds its parent"), i) }
	if parent.MaxDepth == 0 || child.MaxDepth >= parent.MaxDepth {
		return widens()
	}
	if parent.Node.IsRoot() {
		return nil
	}
	from, isPiece := parent.Node.Salt()
	if to, single := child.Node.Salt(); single {
		if isPiece && from != to {
			return widens()
		}
		if piece == nil {
			if isPiece {
				return nil
			}
			if unchecked != nil {
				*unchecked = append(*unchecked, i)
				return nil
			}
			return atLink(refuse(CodeNeedsPieceLabels, "piece labels required to check delegation"), i)
		}
		salt, err := piece.salt()
		if err != nil {
			return atLink(err, i)
		}
		if salt != to {
			return atLink(refuse(CodePieceMismatch, "the labels name a different piece"), i)
		}
		if isPiece {
			return nil
		}
		covered, err := parent.Node.Reaches(piece)
		if err != nil {
			return atLink(err, i)
		}
		if !covered {
			return widens()
		}
		return nil
	}
	if isPiece || child.Node.IsRoot() {
		return widens()
	}
	p, _ := parent.Node.Group()
	q, _ := child.Node.Group()
	if _, ok := relative(p, q); !ok {
		return widens()
	}
	return nil
}

// Verify checks the live chain, including each signature, delegation depth
// and narrowing. Pass nil labels when no group delegates a single piece.
func (c ClaimChain) Verify(now time.Time, piece ClaimLabels) (VerifiedClaim, error) {
	if err := c.checkTime(now, clockSkew); err != nil {
		return VerifiedClaim{}, err
	}
	return c.verifyLinks(piece, nil)
}

// A delivery can outlive its read permission. Its signatures still bind the
// wrapped key. Only inspection may defer checks requiring missing labels.
func (c ClaimChain) verifyLinks(piece ClaimLabels, unchecked *[]int) (VerifiedClaim, error) {
	if len(c.Links) == 0 || len(c.Links) > MaxChainLength {
		return VerifiedClaim{}, refuse(CodeMalformed, "invalid claim chain length")
	}
	root := c.Links[0]
	if root.Node.IsRoot() && root.KeyCommitment != c.GroupKeyCommitment {
		return VerifiedClaim{}, atLink(refuse(CodeCommitmentMismatch, "the root commitment does not match"), 0)
	}
	issuer := c.Ref.Owner
	for i, link := range c.Links {
		if err := c.verifyIssuer(link, issuer, i); err != nil {
			return VerifiedClaim{}, err
		}
		if i > 0 {
			if err := checkStep(c.Links[i-1], link, piece, i, unchecked); err != nil {
				return VerifiedClaim{}, err
			}
		}
		issuer = link.Bearer
	}
	last := c.Links[len(c.Links)-1]
	return VerifiedClaim{
		Descriptor: Descriptor{Ref: c.Ref, Node: last.Node},
		ChainID:    c.ChainID, GroupKeyCommitment: c.GroupKeyCommitment, Expires: c.Expires,
		Bearer: last.Bearer, KeyCommitment: last.KeyCommitment,
	}, nil
}
