package keysmith

// GrantAlgorithm is the key wrapping algorithm implied by format 2.
const GrantAlgorithm = "ECDH-ES+A256GCM/secp256k1"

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

func (d Descriptor) aad() ([]byte, error) {
	return encodeCBOR([]any{uint64(2), d.Node.String(), d.Ref.Owner[:], d.Ref.GroupKeyID[:]})
}

// MarshalBinary encodes the grant as deterministic CBOR.
func (g Grant) MarshalBinary() ([]byte, error) {
	fields := map[any]any{
		uint64(0): uint64(2),
		uint64(1): g.Node.String(),
		uint64(2): g.Ref.Owner[:],
		uint64(3): g.Ref.GroupKeyID[:],
		uint64(4): g.EphemeralKey[:],
		uint64(5): g.Nonce[:],
		uint64(6): g.Ciphertext[:],
	}
	for name, value := range g.Info {
		if raw, ok := value.(RawGrantField); ok {
			if !validGrantField(raw) {
				return nil, refuse(CodeMalformed, "invalid grant extension")
			}
			value = checkedField(raw)
		}
		fields[name] = value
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
	var g Grant
	for key, v := range fields {
		if name, ok := key.(string); ok {
			if g.Info == nil {
				g.Info = make(map[string]any)
			}
			g.Info[name] = v
		} else if n, ok := key.(uint64); !ok || n > 6 {
			return Grant{}, refuse(CodeMalformed, "unknown grant field")
		}
	}
	if err := validateVersion(fields[uint64(0)]); err != nil {
		return Grant{}, err
	}
	text, ok := fields[uint64(1)].(string)
	if !ok {
		return Grant{}, refuse(CodeMalformed, "a grant node must be text")
	}
	g.Node, err = parseWireNode(text)
	if err != nil {
		return Grant{}, err
	}
	if !copyWireBytes(g.Ref.Owner[:], fields[uint64(2)]) ||
		!copyWireBytes(g.Ref.GroupKeyID[:], fields[uint64(3)]) ||
		!copyWireBytes(g.EphemeralKey[:], fields[uint64(4)]) ||
		!copyWireBytes(g.Nonce[:], fields[uint64(5)]) ||
		!copyWireBytes(g.Ciphertext[:], fields[uint64(6)]) {
		return Grant{}, refuse(CodeMalformed, "a grant field has the wrong type or length")
	}
	return g, nil
}

func validateVersion(v any) error {
	switch v {
	case uint64(2):
		return nil
	case uint64(1), "1":
		return refuse(CodeFormat1, "format 1 is not supported")
	default:
		return refuse(CodeMalformed, "unsupported format version")
	}
}

func parseWireNode(s string) (Node, error) {
	node, err := ParseNode(s)
	if err != nil {
		return Node{}, err
	}
	if node.String() != s {
		return Node{}, refuse(CodeMalformed, "a node must be canonical")
	}
	return node, nil
}

func copyWireBytes(dst []byte, v any) bool {
	b, ok := v.([]byte)
	if !ok || len(b) != len(dst) {
		return false
	}
	copy(dst, b)
	return true
}
