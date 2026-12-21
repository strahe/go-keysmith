package keysmith

import (
	"context"

	"github.com/decred/dcrd/dcrec/secp256k1/v4/ecdsa"
)

func signClaim(ctx context.Context, signer Signer, req SignRequest) ([65]byte, error) {
	raw, err := signMessage(ctx, signer, req)
	if err != nil {
		return [65]byte{}, err
	}
	return normalizeClaimSignature(raw)
}

func normalizeClaimSignature(raw []byte) ([65]byte, error) {
	if len(raw) != 65 {
		return [65]byte{}, refuse(CodeInvalidSignature, "a claim signature must be 65 bytes")
	}
	rs, err := NormalizeSignatureRS(raw)
	if err != nil {
		return [65]byte{}, err
	}
	parity := raw[64]
	if parity == 27 || parity == 28 {
		parity -= 27
	}
	if parity > 1 {
		return [65]byte{}, refuse(CodeInvalidSignature, "signature v must be 0, 1, 27 or 28")
	}
	if rs != [64]byte(raw) {
		// Negating s reverses the recovery parity.
		parity ^= 1
	}
	var sig [65]byte
	copy(sig[:], rs[:])
	sig[64] = 27 + parity
	return sig, nil
}

func validateWireSignature(sig [65]byte) error {
	canonical, err := normalizeClaimSignature(sig[:])
	if err != nil {
		return err
	}
	if canonical != sig {
		return refuse(CodeInvalidSignature, "a claim signature must have low s and v of 27 or 28")
	}
	return nil
}

func recoverClaim(req SignRequest, sig [65]byte) (Address, error) {
	if err := validateWireSignature(sig); err != nil {
		return Address{}, err
	}
	compact := [65]byte{sig[64]}
	copy(compact[1:], sig[:64])
	digest := req.Digest()
	pub, _, err := ecdsa.RecoverCompact(compact[:], digest[:])
	if err != nil {
		return Address{}, refuse(CodeInvalidSignature, "could not recover the claim signer")
	}
	return addressOf(pub), nil
}
