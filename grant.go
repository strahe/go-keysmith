package keysmith

// GrantAlgorithm is the key wrapping algorithm implied by format 2.
const GrantAlgorithm = "ECDH-ES+A256GCM/secp256k1"

const (
	grantVersion      uint64 = 0
	grantNode         uint64 = 1
	grantOwner        uint64 = 2
	grantGroupKeyID   uint64 = 3
	grantEphemeralKey uint64 = 4
	grantNonce        uint64 = 5
	grantCiphertext   uint64 = 6
)

// Grant carries a node key wrapped for one recipient. Info holds optional,
// unauthenticated fields such as "pieceCid". Values containing maps with
// array or map keys are preserved as [RawGrantField]. Never use Info for
// authorization.
type Grant struct {
	Descriptor
	EphemeralKey [65]byte
	Nonce        [12]byte
	Ciphertext   [48]byte
	Info         map[string]any
}

func isFixedGrantField(key any) bool {
	n, ok := key.(uint64)
	return ok && n <= grantCiphertext
}

func (d Descriptor) aad() ([]byte, error) {
	return encodeCBOR([]any{uint64(2), d.Node.String(), d.Ref.Owner[:], d.Ref.GroupKeyID[:]})
}

// MarshalBinary encodes the grant as deterministic CBOR.
func (g Grant) MarshalBinary() ([]byte, error) {
	fields := map[any]any{
		grantVersion:      uint64(2),
		grantNode:         g.Node.String(),
		grantOwner:        g.Ref.Owner[:],
		grantGroupKeyID:   g.Ref.GroupKeyID[:],
		grantEphemeralKey: g.EphemeralKey[:],
		grantNonce:        g.Nonce[:],
		grantCiphertext:   g.Ciphertext[:],
	}
	if err := addGrantInfo(fields, g.Info); err != nil {
		return nil, err
	}
	return encodeCBOR(fields)
}

// ParseGrant reads a format 2 grant without opening it. The descriptor
// is authenticated only when the recipient unwraps the key.
func ParseGrant(data []byte) (Grant, error) {
	fields, err := decodeGrantFields(data)
	if err != nil {
		return Grant{}, err
	}
	info, err := readGrantInfo(fields)
	if err != nil {
		return Grant{}, err
	}
	if err := validateVersion(fields[grantVersion]); err != nil {
		return Grant{}, err
	}
	text, ok := fields[grantNode].(string)
	if !ok {
		return Grant{}, refuse(CodeMalformed, "a grant node must be text")
	}
	g := Grant{Info: info}
	g.Node, err = parseWireNode(text)
	if err != nil {
		return Grant{}, err
	}
	if !copyWireBytes(g.Ref.Owner[:], fields[grantOwner]) ||
		!copyWireBytes(g.Ref.GroupKeyID[:], fields[grantGroupKeyID]) ||
		!copyWireBytes(g.EphemeralKey[:], fields[grantEphemeralKey]) ||
		!copyWireBytes(g.Nonce[:], fields[grantNonce]) ||
		!copyWireBytes(g.Ciphertext[:], fields[grantCiphertext]) {
		return Grant{}, refuse(CodeMalformed, "a grant field has the wrong type or length")
	}
	return g, nil
}
