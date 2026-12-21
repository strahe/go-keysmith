package keysmith

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"time"
)

// MaxRequestLifetime is the nominal lifetime of a read request. Providers
// allow an additional minute for clock skew.
const MaxRequestLifetime = 5 * time.Minute

// HeaderOptions controls short-lived request headers. ExpiresIn defaults to
// four minutes and otherwise must be a positive whole number of seconds.
type HeaderOptions struct {
	Now       time.Time
	ExpiresIn time.Duration
}

// VerifyOptions identifies the actual fetch at the serving provider. A zero
// Now uses the system clock.
type VerifyOptions struct {
	PieceCID []byte
	Piece    ClaimLabels
	ChainID  uint64
	Now      time.Time
}

// ReadRequest is either a [PieceRequest] or an explicit [ScopeRequest].
type ReadRequest interface{ readRequest() }

// PieceRequest names the binary CID being fetched.
type PieceRequest struct {
	PieceCID  []byte
	Expires   time.Time
	Signature [65]byte
}

// ScopeRequest covers everything reached by its own claim chain.
type ScopeRequest struct {
	Expires   time.Time
	Signature [65]byte
}

func (PieceRequest) readRequest() {}
func (ScopeRequest) readRequest() {}

// Presentation is the payload presented to a provider with a gated fetch.
type Presentation struct {
	Chain   ClaimChain
	Request ReadRequest
}

func requestWindow(expires, now int64) error {
	switch {
	case expires < now-clockSkew:
		return refuse(CodeExpired, "the request has expired")
	case expires > now+int64(MaxRequestLifetime/time.Second)+clockSkew:
		return refuse(CodeMalformed, "the request expires too far in the future")
	}
	return nil
}

func (c ClaimChain) requestMessage(cid []byte, expires int64) SignRequest {
	network := uintField("chainId", "uint256", c.ChainID)
	expiry := uintField("expires", "uint64", uint64(expires))
	if cid != nil {
		piece := signField{TypedField: TypedField{"pieceCid", "bytes"}, value: "0x" + hex.EncodeToString(cid), word: [32]byte(keccak256(cid))}
		return SignRequest{"ReadRequest", []signField{network, piece, expiry}}
	}
	last := c.grantMessage(c.Links[len(c.Links)-1]).Digest()
	return SignRequest{"ReadScopeRequest", []signField{network, fixedField("grant", "bytes32", last[:]), expiry}}
}

func (c ClaimChain) signRead(ctx context.Context, signer Signer, cid []byte, expires, now time.Time) ([65]byte, error) {
	var none [65]byte
	if len(c.Links) == 0 || len(c.Links) > MaxChainLength {
		return none, refuse(CodeMalformed, "invalid claim chain length")
	}
	if now.IsZero() {
		now = time.Now()
	}
	if err := c.checkTime(now, 0); err != nil {
		return none, err
	}
	exp, err := unixSeconds(expires)
	if err != nil {
		return none, err
	}
	if err := requestWindow(exp, now.Unix()); err != nil {
		return none, err
	}
	return signClaim(ctx, signer, c.requestMessage(cid, exp))
}

// SignPieceRequest signs a request for one CID. The signer must be the final
// bearer. An inspected chain suffices before the piece labels are available.
func (c ClaimChain) SignPieceRequest(ctx context.Context, signer Signer, cid []byte, expires, now time.Time) (PieceRequest, error) {
	if len(cid) == 0 {
		return PieceRequest{}, refuse(CodeMalformed, "a piece request needs a nonempty CID")
	}
	id := bytes.Clone(cid)
	sig, err := c.signRead(ctx, signer, id, expires, now)
	if err != nil {
		return PieceRequest{}, err
	}
	return PieceRequest{PieceCID: id, Expires: expires.Truncate(time.Second), Signature: sig}, nil
}

// SignScopeRequest signs a request bound to this chain's final grant.
func (c ClaimChain) SignScopeRequest(ctx context.Context, signer Signer, expires, now time.Time) (ScopeRequest, error) {
	sig, err := c.signRead(ctx, signer, nil, expires, now)
	if err != nil {
		return ScopeRequest{}, err
	}
	return ScopeRequest{Expires: expires.Truncate(time.Second), Signature: sig}, nil
}

// AuthorizationHeader returns the FOC-Grant Authorization value for one CID.
func (c ClaimChain) AuthorizationHeader(ctx context.Context, signer Signer, cid []byte, opts HeaderOptions) (string, error) {
	if len(cid) == 0 {
		return "", refuse(CodeMalformed, "a piece request needs a nonempty CID")
	}
	return c.header(ctx, signer, cid, opts)
}

// ScopeAuthorizationHeader grants anyone who sees the header access to all
// pieces covered by the chain until expiry. Use only for trusted recipients.
func (c ClaimChain) ScopeAuthorizationHeader(ctx context.Context, signer Signer, opts HeaderOptions) (string, error) {
	return c.header(ctx, signer, nil, opts)
}

func (c ClaimChain) header(ctx context.Context, signer Signer, cid []byte, opts HeaderOptions) (string, error) {
	if opts.Now.IsZero() {
		opts.Now = time.Now()
	}
	if opts.ExpiresIn == 0 {
		opts.ExpiresIn = MaxRequestLifetime - clockSkew*time.Second
	}
	if opts.ExpiresIn < time.Second || opts.ExpiresIn%time.Second != 0 {
		return "", refuse(CodeMalformed, "lifetime must be positive whole seconds")
	}
	if len(c.Links) > MaxChainLength {
		return "", refuse(CodeMalformed, "invalid claim chain length")
	}
	p := Presentation{Chain: c.clone()}
	expires := opts.Now.Add(opts.ExpiresIn)
	var err error
	if cid == nil {
		p.Request, err = p.Chain.SignScopeRequest(ctx, signer, expires, opts.Now)
	} else {
		p.Request, err = p.Chain.SignPieceRequest(ctx, signer, cid, expires, opts.Now)
	}
	if err != nil {
		return "", err
	}
	data, err := p.MarshalBinary()
	if err != nil {
		return "", err
	}
	return "FOC-Grant " + base64.RawURLEncoding.EncodeToString(data), nil
}

func requestParts(req ReadRequest) (cid []byte, expires time.Time, sig [65]byte, err error) {
	switch r := req.(type) {
	case PieceRequest:
		if len(r.PieceCID) != 0 {
			return r.PieceCID, r.Expires, r.Signature, nil
		}
	case ScopeRequest:
		return nil, r.Expires, r.Signature, nil
	case *PieceRequest:
		if r != nil {
			return requestParts(*r)
		}
	case *ScopeRequest:
		if r != nil {
			return requestParts(*r)
		}
	}
	return nil, time.Time{}, sig, refuse(CodeMalformed, "invalid read request")
}

// MarshalBinary encodes a presentation as deterministic CBOR.
func (p Presentation) MarshalBinary() ([]byte, error) {
	cid, expires, sig, err := requestParts(p.Request)
	if err != nil {
		return nil, err
	}
	exp, err := unixSeconds(expires)
	if err != nil {
		return nil, err
	}
	if err := validateWireSignature(sig); err != nil {
		return nil, err
	}
	payload := map[any]any{uint64(1): uint64(exp), uint64(2): sig[:]}
	if cid != nil {
		payload[uint64(0)] = cid
	}
	return encodeContainer(p.Chain, payload)
}

// ParsePresentation decodes the CBOR payload without verifying authority.
func ParsePresentation(data []byte) (Presentation, error) {
	c, raw, err := decodeContainer(data)
	if err != nil {
		return Presentation{}, err
	}
	m, ok := raw.(map[any]any)
	if !ok {
		return Presentation{}, refuse(CodeMalformed, "a request must be a map")
	}
	for k := range m {
		if n, ok := k.(uint64); !ok || n > 2 {
			return Presentation{}, refuse(CodeMalformed, "unknown request field")
		}
	}
	expires, err := wireSeconds(m[uint64(1)])
	if err != nil {
		return Presentation{}, err
	}
	sig, err := wireSignature(m[uint64(2)])
	if err != nil {
		return Presentation{}, err
	}
	if raw, exists := m[uint64(0)]; exists {
		cid, ok := raw.([]byte)
		if !ok || len(cid) == 0 {
			return Presentation{}, refuse(CodeMalformed, "a piece request needs a nonempty CID")
		}
		return Presentation{c, PieceRequest{cid, expires, sig}}, nil
	}
	return Presentation{c, ScopeRequest{expires, sig}}, nil
}

// VerifyPresentation checks a binary presentation against the actual fetch
// and the provider's clock, network and piece labels.
func VerifyPresentation(data []byte, opts VerifyOptions) (VerifiedClaim, error) {
	if err := validateChainID(opts.ChainID); err != nil {
		return VerifiedClaim{}, err
	}
	if opts.PieceCID == nil {
		return VerifiedClaim{}, refuse(CodeMalformed, "a fetch needs a CID")
	}
	p, err := ParsePresentation(data)
	if err != nil {
		return VerifiedClaim{}, err
	}
	if opts.Now.IsZero() {
		opts.Now = time.Now()
	}
	claim, err := p.Chain.Verify(opts.Now, opts.Piece)
	if err != nil {
		return VerifiedClaim{}, err
	}
	if claim.ChainID != opts.ChainID {
		return VerifiedClaim{}, refuse(CodeNotCovered, "the chain names another network")
	}
	cid, expires, sig, err := requestParts(p.Request)
	if err != nil {
		return VerifiedClaim{}, err
	}
	if cid != nil && !bytes.Equal(cid, opts.PieceCID) {
		return VerifiedClaim{}, refuse(CodePieceMismatch, "the request names another piece")
	}
	if err := requestWindow(expires.Unix(), opts.Now.Unix()); err != nil {
		return VerifiedClaim{}, err
	}
	addr, err := recoverClaim(p.Chain.requestMessage(cid, expires.Unix()), sig)
	if err != nil {
		return VerifiedClaim{}, err
	}
	if addr != claim.Bearer {
		return VerifiedClaim{}, refuse(CodeWrongSigner, "request signed by the wrong bearer")
	}
	owner, named, err := opts.Piece.owner()
	if err != nil {
		return VerifiedClaim{}, err
	}
	if named {
		if err := claim.checkPiece(opts.Piece, owner, CodeNotCovered); err != nil {
			return VerifiedClaim{}, err
		}
	}
	return claim, nil
}

func (v VerifiedClaim) checkPiece(l ClaimLabels, owner Address, outside Code) error {
	if owner != v.Ref.Owner {
		return refuse(CodeNotCovered, "piece owned by another wallet")
	}
	id, err := l.id()
	if err != nil {
		return err
	}
	if id != v.Ref.GroupKeyID {
		return refuse(CodeNotCovered, "piece belongs to another group key")
	}
	if _, err := l.salt(); err != nil {
		return err
	}
	if _, err := l.group(); err != nil {
		return err
	}
	ok, err := v.Node.Reaches(l)
	if err != nil {
		return err
	}
	if !ok {
		return refuse(outside, "the claim does not cover this piece")
	}
	return nil
}
