package keysmith

import (
	"context"
	"encoding/binary"
	"encoding/hex"
	"strings"

	"golang.org/x/crypto/sha3"
)

// Signer signs EIP-712 requests. Sign either the digest or the typed data,
// without adding a message prefix. GroupKey signatures are root secrets:
// they must be deterministic (RFC 6979) and must never be stored or logged.
// Return r||s||v, or r||s for GroupKey only.
type Signer interface {
	Sign(ctx context.Context, req SignRequest) ([]byte, error)
}

// SignerFunc adapts a signing function to [Signer].
type SignerFunc func(context.Context, SignRequest) ([]byte, error)

// Sign calls f.
func (f SignerFunc) Sign(ctx context.Context, req SignRequest) ([]byte, error) {
	return f(ctx, req)
}

// TypedField describes one field in an EIP-712 type.
type TypedField struct {
	Name string `json:"name"`
	Type string `json:"type"`
}

// TypedData is a wallet-ready EIP-712 payload.
type TypedData struct {
	Domain      map[string]string       `json:"domain"`
	Types       map[string][]TypedField `json:"types"`
	PrimaryType string                  `json:"primaryType"`
	Message     map[string]any          `json:"message"`
}

// SignRequest is a read-only Keysmith message. Its digest and wallet payload
// describe the same ordered fields.
type SignRequest struct {
	primary string
	fields  []signField
}

type signField struct {
	TypedField
	value any
	word  [32]byte
}

const (
	domainName    = "Filecoin Encryption"
	domainVersion = "2"
)

var domainSeparator = keccak256(
	keccak256([]byte("EIP712Domain(string name,string version)")),
	keccak256([]byte(domainName)),
	keccak256([]byte(domainVersion)),
)

func keccak256(parts ...[]byte) []byte {
	h := sha3.NewLegacyKeccak256()
	for _, part := range parts {
		h.Write(part)
	}
	return h.Sum(nil)
}

func addressField(name string, address Address) signField {
	f := signField{TypedField: TypedField{name, "address"}, value: address.String()}
	copy(f.word[12:], address[:])
	return f
}

func fixedField(name, typ string, b []byte) signField {
	f := signField{TypedField: TypedField{name, typ}, value: "0x" + hex.EncodeToString(b)}
	copy(f.word[:], b)
	return f
}

func uintField(name, typ string, v uint64) signField {
	f := signField{TypedField: TypedField{name, typ}, value: v}
	binary.BigEndian.PutUint64(f.word[24:], v)
	return f
}

func textField(name, v string) signField {
	return signField{TypedField: TypedField{name, "string"}, value: v, word: [32]byte(keccak256([]byte(v)))}
}

// Message returns the wallet request for deriving this group key.
func (ref GroupKeyRef) Message() SignRequest {
	return SignRequest{"GroupKey", []signField{
		addressField("owner", ref.Owner),
		fixedField("groupKeyId", "bytes16", ref.GroupKeyID[:]),
	}}
}

// PrimaryType identifies the message the wallet is asked to sign.
func (r SignRequest) PrimaryType() string { return r.primary }

// Domain returns a fresh copy of the EIP-712 domain.
func (r SignRequest) Domain() map[string]string {
	return map[string]string{"name": domainName, "version": domainVersion}
}

// Types returns the domain and message schemas, in signing order.
func (r SignRequest) Types() map[string][]TypedField {
	fields := make([]TypedField, len(r.fields))
	for i, f := range r.fields {
		fields[i] = f.TypedField
	}
	return map[string][]TypedField{
		"EIP712Domain": {{"name", "string"}, {"version", "string"}},
		r.primary:      fields,
	}
}

// TypedData returns a copy suitable for eth_signTypedData_v4.
func (r SignRequest) TypedData() TypedData {
	msg := make(map[string]any, len(r.fields))
	for _, f := range r.fields {
		msg[f.Name] = f.value
	}
	return TypedData{Domain: r.Domain(), Types: r.Types(), PrimaryType: r.primary, Message: msg}
}

// Digest returns the 32-byte EIP-712 digest for a local signer.
func (r SignRequest) Digest() [32]byte {
	var schema strings.Builder
	schema.WriteString(r.primary)
	schema.WriteByte('(')
	words := make([][]byte, len(r.fields)+1)
	for i := range r.fields {
		f := &r.fields[i]
		if i != 0 {
			schema.WriteByte(',')
		}
		schema.WriteString(f.Type)
		schema.WriteByte(' ')
		schema.WriteString(f.Name)
		words[i+1] = f.word[:]
	}
	schema.WriteByte(')')
	words[0] = keccak256([]byte(schema.String()))
	return [32]byte(keccak256([]byte{0x19, 0x01}, domainSeparator, keccak256(words...)))
}

func signMessage(ctx context.Context, signer Signer, req SignRequest) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if signer == nil {
		return nil, refuse(CodeMalformed, "a signer is required")
	}
	sig, err := signer.Sign(ctx, req)
	if err != nil {
		return nil, err
	}
	return sig, ctx.Err()
}
