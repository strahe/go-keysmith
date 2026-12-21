package keysmith

import (
	"time"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"
)

// Delivery bundles a claim chain and the node key wrapped for its final
// bearer. Send a delivery to the recipient, and a [Presentation] to a provider.
type Delivery struct {
	Chain ClaimChain
	Grant Grant
}

// Inspection contains lookup hints verified before an envelope is available.
// UncheckedLinks lists zero-based indexes that still require piece labels.
// An inspection alone does not establish coverage of a particular piece.
type Inspection struct {
	Chain          ClaimChain
	Owner          Address
	Expired        bool
	UncheckedLinks []int
}

// OpenOptions supplies the envelope labels for deferred checks. A zero Now
// uses the system clock.
type OpenOptions struct {
	Piece ClaimLabels
	Now   time.Time
}

// OpenedDelivery contains a verified claim and its matching node key.
// Destroy Key after use. An expired delivery can still decrypt local data.
type OpenedDelivery struct {
	Delivery
	Claim   VerifiedClaim
	Key     *HeldKey
	Expired bool
}

func (d Delivery) checkBinding() error {
	links := d.Chain.Links
	if len(links) == 0 || d.Grant.Ref != d.Chain.Ref || d.Grant.Node != links[len(links)-1].Node {
		return refuse(CodeMalformed, "the delivery grant does not name the final claim")
	}
	return nil
}

// MarshalBinary returns a format 2 CBOR delivery.
func (d Delivery) MarshalBinary() ([]byte, error) {
	if err := d.checkBinding(); err != nil {
		return nil, err
	}
	raw, err := d.Grant.MarshalBinary()
	if err != nil {
		return nil, err
	}
	return encodeContainer(d.Chain, raw)
}

// ParseDelivery decodes an untrusted delivery without checking its signatures.
func ParseDelivery(data []byte) (Delivery, error) {
	chain, body, err := decodeContainer(data)
	if err != nil {
		return Delivery{}, err
	}
	wire, ok := body.([]byte)
	if !ok {
		return Delivery{}, refuse(CodeMalformed, "expected a binary grant in the delivery")
	}
	g, err := ParseGrant(wire)
	if err != nil {
		return Delivery{}, err
	}
	return Delivery{Chain: chain, Grant: g}, nil
}

func (d Delivery) verify(bearer Address, piece ClaimLabels, unchecked *[]int) (VerifiedClaim, error) {
	claim, err := d.Chain.verifyLinks(piece, unchecked)
	if err != nil {
		return VerifiedClaim{}, err
	}
	if claim.Bearer != bearer {
		return VerifiedClaim{}, refuse(CodeWrongBearer, "this delivery is for another recipient")
	}
	if err := d.checkBinding(); err != nil {
		return VerifiedClaim{}, err
	}
	return claim, nil
}

// InspectDelivery checks signatures, depth, bearer and grant binding without
// unwrapping the key. An unexpired chain can sign a request for the piece.
// After fetching it, pass its labels to [OpenDelivery].
func InspectDelivery(bearer Address, data []byte, now time.Time) (Inspection, error) {
	at, err := nowSeconds(now)
	if err != nil {
		return Inspection{}, err
	}
	d, err := ParseDelivery(data)
	if err != nil {
		return Inspection{}, err
	}
	var pending []int
	claim, err := d.verify(bearer, nil, &pending)
	if err != nil {
		return Inspection{}, err
	}
	return Inspection{Chain: d.Chain, Owner: claim.Ref.Owner, Expired: claim.Expires.Unix() <= at, UncheckedLinks: pending}, nil
}

// OpenDelivery verifies the entire chain, opens the grant with the recipient's
// signing key and checks the recovered key against the signed commitment.
// A group delegated to a piece needs that piece's labels.
func OpenDelivery(privateKey, data []byte, opts OpenOptions) (*OpenedDelivery, error) {
	at, err := nowSeconds(opts.Now)
	if err != nil {
		return nil, err
	}
	d, err := ParseDelivery(data)
	if err != nil {
		return nil, err
	}
	if err := checkPrivateKey(privateKey); err != nil {
		return nil, err
	}
	sk := secp256k1.PrivKeyFromBytes(privateKey)
	bearer := addressOf(sk.PubKey())
	sk.Zero()
	claim, err := d.verify(bearer, opts.Piece, nil)
	if err != nil {
		return nil, err
	}
	if opts.Piece != nil {
		owner, present, err := opts.Piece.owner()
		if err != nil {
			return nil, err
		}
		if !present {
			owner = claim.Ref.Owner
		}
		code := CodeNotCovered
		if _, single := claim.Node.Salt(); single {
			code = CodePieceMismatch
		}
		if err := claim.checkPiece(opts.Piece, owner, code); err != nil {
			return nil, err
		}
	}
	key, err := d.Grant.Unwrap(privateKey)
	if err != nil {
		return nil, err
	}
	commitment, err := key.Commitment()
	if err != nil {
		key.Destroy()
		return nil, err
	}
	if commitment != claim.KeyCommitment {
		key.Destroy()
		return nil, refuse(CodeCommitmentMismatch, "the delivered key does not match its signed commitment")
	}
	return &OpenedDelivery{Delivery: d, Claim: claim, Key: key, Expired: claim.Expires.Unix() <= at}, nil
}
