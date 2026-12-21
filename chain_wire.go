package keysmith

import "time"

const (
	linkVersion            uint64 = 0
	linkNode               uint64 = 1
	linkOwner              uint64 = 2
	linkGroupKeyID         uint64 = 3
	linkBearer             uint64 = 4
	linkMaxDepth           uint64 = 5
	linkChainID            uint64 = 6
	linkKeyCommitment      uint64 = 7
	linkSignature          uint64 = 8
	linkPieceCID           uint64 = 9
	linkGroupKeyCommitment uint64 = 10
	linkExpires            uint64 = 11
)

// Deliveries and presentations share the same version and chain. The final
// item is a wrapped grant for the recipient or a request for the provider.
func encodeContainer(chain ClaimChain, payload any) ([]byte, error) {
	if len(chain.Links) == 0 || len(chain.Links) > MaxChainLength {
		return nil, refuse(CodeMalformed, "invalid claim chain length")
	}
	if err := validateChainID(chain.ChainID); err != nil {
		return nil, atLink(err, 0)
	}
	expires, err := unixSeconds(chain.Expires)
	if err != nil {
		return nil, atLink(err, 0)
	}
	links := make([]any, len(chain.Links))
	for i := range chain.Links {
		link := &chain.Links[i]
		if err := validateWireSignature(link.Signature); err != nil {
			return nil, atLink(err, i)
		}
		fields := map[uint64]any{
			linkVersion:       uint64(2),
			linkNode:          link.Node.String(),
			linkBearer:        link.Bearer[:],
			linkMaxDepth:      link.MaxDepth,
			linkKeyCommitment: link.KeyCommitment[:],
			linkSignature:     link.Signature[:],
		}
		if i == 0 {
			fields[linkOwner] = chain.Ref.Owner[:]
			fields[linkGroupKeyID] = chain.Ref.GroupKeyID[:]
			fields[linkChainID] = chain.ChainID
			fields[linkGroupKeyCommitment] = chain.GroupKeyCommitment[:]
			fields[linkExpires] = expires
		}
		if link.PieceCID != nil {
			fields[linkPieceCID] = link.PieceCID
		}
		links[i] = fields
	}
	return encodeCBOR([]any{uint64(2), links, payload})
}

func decodeContainer(data []byte) (ClaimChain, any, error) {
	value, err := decodeCBOR(data)
	if err != nil {
		return ClaimChain{}, nil, err
	}
	items, ok := value.([]any)
	if !ok || len(items) != 3 {
		return ClaimChain{}, nil, refuse(CodeMalformed, "a credential must be an array of three items")
	}
	if err := validateVersion(items[0]); err != nil {
		return ClaimChain{}, nil, err
	}
	links, ok := items[1].([]any)
	if !ok || len(links) == 0 || len(links) > MaxChainLength {
		return ClaimChain{}, nil, refuse(CodeMalformed, "invalid claim chain length")
	}
	var fields [MaxChainLength]map[any]any
	for i, link := range links {
		fields[i], err = linkFields(link, i == 0)
		if err != nil {
			return ClaimChain{}, nil, atLink(err, i)
		}
	}
	chain, err := decodeRoot(fields[0])
	if err != nil {
		return ClaimChain{}, nil, atLink(err, 0)
	}
	chain.Links = make([]Claim, len(links))
	for i := range links {
		chain.Links[i], err = decodeLink(fields[i])
		if err != nil {
			return ClaimChain{}, nil, atLink(err, i)
		}
	}
	return chain, items[2], nil
}

func linkFields(value any, root bool) (map[any]any, error) {
	fields, ok := value.(map[any]any)
	if !ok {
		return nil, refuse(CodeMalformed, "a claim link must be a map")
	}
	for key := range fields {
		switch key {
		case linkVersion, linkNode, linkBearer, linkMaxDepth, linkKeyCommitment, linkSignature, linkPieceCID:
		case linkOwner, linkGroupKeyID, linkChainID, linkGroupKeyCommitment, linkExpires:
			if !root {
				return nil, refuse(CodeMalformed, "a delegation repeats a root-only field")
			}
		default:
			return nil, refuse(CodeMalformed, "unknown claim field")
		}
	}
	return fields, validateVersion(fields[linkVersion])
}

func decodeRoot(fields map[any]any) (ClaimChain, error) {
	var c ClaimChain
	if !copyWireBytes(c.Ref.Owner[:], fields[linkOwner]) ||
		!copyWireBytes(c.Ref.GroupKeyID[:], fields[linkGroupKeyID]) ||
		!copyWireBytes(c.GroupKeyCommitment[:], fields[linkGroupKeyCommitment]) {
		return ClaimChain{}, refuse(CodeMalformed, "a root claim field has the wrong type or length")
	}
	id, ok := fields[linkChainID].(uint64)
	if !ok {
		return ClaimChain{}, refuse(CodeMalformed, "missing or invalid chain id")
	}
	if err := validateChainID(id); err != nil {
		return ClaimChain{}, err
	}
	c.ChainID = id
	var err error
	c.Expires, err = wireSeconds(fields[linkExpires])
	return c, err
}

func decodeLink(fields map[any]any) (Claim, error) {
	var link Claim
	node, ok := fields[linkNode].(string)
	if !ok {
		return Claim{}, refuse(CodeMalformed, "a claim node must be text")
	}
	var err error
	link.Node, err = parseWireNode(node)
	if err != nil {
		return Claim{}, err
	}
	if cid, present := fields[linkPieceCID]; present {
		link.PieceCID, ok = cid.([]byte)
		if !ok {
			return Claim{}, refuse(CodeMalformed, "a piece locator must be bytes")
		}
	}
	if !copyWireBytes(link.Bearer[:], fields[linkBearer]) ||
		!copyWireBytes(link.KeyCommitment[:], fields[linkKeyCommitment]) {
		return Claim{}, refuse(CodeMalformed, "a claim field has the wrong type or length")
	}
	depth, ok := fields[linkMaxDepth].(uint64)
	if !ok || depth > 255 {
		return Claim{}, refuse(CodeMalformed, "invalid delegation depth")
	}
	link.MaxDepth = uint8(depth)
	link.Signature, err = wireSignature(fields[linkSignature])
	return link, err
}

func wireSignature(v any) ([65]byte, error) {
	var sig [65]byte
	if !copyWireBytes(sig[:], v) {
		return [65]byte{}, refuse(CodeInvalidSignature, "a signature must be 65 bytes")
	}
	if err := validateWireSignature(sig); err != nil {
		return [65]byte{}, err
	}
	return sig, nil
}

func wireSeconds(v any) (time.Time, error) {
	seconds, ok := v.(uint64)
	if !ok || seconds > maxSafeInteger {
		return time.Time{}, refuse(CodeMalformed, "invalid Unix timestamp")
	}
	return time.Unix(int64(seconds), 0).UTC(), nil
}
