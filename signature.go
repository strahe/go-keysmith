package keysmith

import (
	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/decred/dcrd/dcrec/secp256k1/v4/ecdsa"
)

const signatureSize = 64

// NormalizeSignatureRS returns the low-s r||s used for group key derivation.
// It accepts r||s or r||s||v, ignores v and does not verify the signer.
// The result is secret. Clear it after use.
func NormalizeSignatureRS(sig []byte) (rs [64]byte, err error) {
	err = canonicalSignature(&rs, sig)
	return rs, err
}

// canonicalSignature writes r||s to rs, with s in the lower half of the curve
// order, from a 64-byte r||s or 65-byte r||s||v signature.
func canonicalSignature(rs *[signatureSize]byte, sig []byte) error {
	if len(sig) != signatureSize && len(sig) != signatureSize+1 {
		return refuse(CodeInvalidSignature,
			"expected a 64- or 65-byte ECDSA signature; contract accounts and smart wallets cannot root a group key")
	}
	var r, s secp256k1.ModNScalar
	defer r.Zero()
	defer s.Zero()
	if r.SetByteSlice(sig[:32]) || r.IsZero() || s.SetByteSlice(sig[32:signatureSize]) || s.IsZero() {
		return refuse(CodeInvalidSignature, "signature r and s must lie in [1, n-1]")
	}
	if s.IsOverHalfOrder() {
		s.Negate()
	}
	copy(rs[:32], sig[:32])
	s.PutBytesUnchecked(rs[32:])
	return nil
}

// assertSignedBy checks that rs is a signature over digest by owner. rs holds
// no recovery id, so both candidates are tried.
func assertSignedBy(owner Address, digest []byte, rs *[signatureSize]byte) error {
	var compact [1 + signatureSize]byte
	defer clear(compact[:])
	copy(compact[1:], rs[:])
	recovered := false
	for parity := range byte(2) {
		compact[0] = 27 + parity
		pub, _, err := ecdsa.RecoverCompact(compact[:], digest)
		if err != nil {
			continue
		}
		if addressOf(pub) == owner {
			return nil
		}
		recovered = true
	}
	if !recovered {
		return refuse(CodeInvalidSignature, "could not recover a signer from this ECDSA signature")
	}
	return refuse(CodeWrongSigner,
		"this signature is not from the group key owner; only the owner's wallet can sign for its group key")
}

func addressOf(pub *secp256k1.PublicKey) Address {
	var a Address
	copy(a[:], keccak256(pub.SerializeUncompressed()[1:])[12:])
	return a
}
