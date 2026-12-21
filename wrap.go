package keysmith

import (
	"crypto/aes"
	"crypto/cipher"
	"math/big"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"
)

// AgreementPublicKey derives the uncompressed public key a sender needs to
// share a key with this wallet. Publish the result alongside the address.
// privateKey is the wallet's 32-byte secp256k1 signing key.
func AgreementPublicKey(privateKey []byte) ([]byte, error) {
	sk, err := agreementKey(privateKey)
	if err != nil {
		return nil, err
	}
	defer sk.Zero()
	return sk.PubKey().SerializeUncompressed(), nil
}

func checkPrivateKey(privateKey []byte) error {
	var check secp256k1.ModNScalar
	defer check.Zero()
	if len(privateKey) != 32 || check.SetByteSlice(privateKey) || check.IsZero() {
		return refuse(CodeMalformed, "expected a valid secp256k1 private key")
	}
	return nil
}

func agreementKey(privateKey []byte) (*secp256k1.PrivateKey, error) {
	if err := checkPrivateKey(privateKey); err != nil {
		return nil, err
	}
	seed, err := deriveKey(privateKey, nil, "foc/acl/ecdh/v2", 48)
	if err != nil {
		return nil, err
	}
	defer clear(seed)
	// Format 2 maps the full 48-byte big-endian seed into [1, n-1].
	one := big.NewInt(1)
	maxScalar := new(big.Int).Sub(secp256k1.Params().N, one)
	n := new(big.Int).SetBytes(seed)
	defer clear(n.Bits())
	n.Mod(n, maxScalar)
	n.Add(n, one)
	defer clear(n.Bits())
	return secp256k1.PrivKeyFromBytes(n.FillBytes(seed[:32])), nil
}

func parsePoint(encoded []byte) (*secp256k1.PublicKey, error) {
	if (len(encoded) == 33 && (encoded[0] == 2 || encoded[0] == 3)) || (len(encoded) == 65 && encoded[0] == 4) {
		if pk, err := secp256k1.ParsePubKey(encoded); err == nil {
			return pk, nil
		}
	}
	return nil, refuse(CodeMalformed, "invalid secp256k1 public key")
}

func wrapCipher(sk *secp256k1.PrivateKey, peer *secp256k1.PublicKey, ephemeral, recipient []byte) (cipher.AEAD, error) {
	secret := secp256k1.GenerateSharedSecret(sk, peer)
	defer clear(secret)
	var material [32 + 65 + 65]byte
	defer clear(material[:])
	copy(material[:], secret)
	copy(material[32:], ephemeral)
	copy(material[97:], recipient)
	kek, err := deriveKey(material[:], nil, "foc/acl/wrap/v2", keySize)
	if err != nil {
		return nil, err
	}
	defer clear(kek)
	block, err := aes.NewCipher(kek)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCMWithRandomNonce(block)
}

// WrapTo wraps this node's key for a compressed or uncompressed agreement
// public key. A grant conveys decryption capability without a read claim.
func (k *HeldKey) WrapTo(recipientPublicKey []byte) (Grant, error) {
	recipient, err := parsePoint(recipientPublicKey)
	if err != nil {
		return Grant{}, err
	}
	aad, err := k.desc.aad()
	if err != nil {
		return Grant{}, err
	}
	ephemeral, err := secp256k1.GeneratePrivateKey()
	if err != nil {
		return Grant{}, err
	}
	defer ephemeral.Zero()
	g := Grant{Descriptor: k.desc}
	copy(g.EphemeralKey[:], ephemeral.PubKey().SerializeUncompressed())
	aead, err := wrapCipher(ephemeral, recipient, g.EphemeralKey[:], recipient.SerializeUncompressed())
	if err != nil {
		return Grant{}, err
	}
	err = k.secret.withKey(func(key []byte) error {
		sealed := aead.Seal(nil, nil, key, aad)
		copy(g.Nonce[:], sealed)
		copy(g.Ciphertext[:], sealed[len(g.Nonce):])
		return nil
	})
	if err != nil {
		return Grant{}, err
	}
	return g, nil
}

// Unwrap parses and opens a binary grant with the recipient's signing key.
func Unwrap(privateKey, encoded []byte) (*HeldKey, error) {
	g, err := ParseGrant(encoded)
	if err != nil {
		return nil, err
	}
	return g.Unwrap(privateKey)
}

// Unwrap authenticates the descriptor and opens the wrapped key. The sender's
// identity and the informational fields are not authenticated by a bare grant.
func (g Grant) Unwrap(privateKey []byte) (*HeldKey, error) {
	sk, err := agreementKey(privateKey)
	if err != nil {
		return nil, err
	}
	defer sk.Zero()
	ephemeral, err := parsePoint(g.EphemeralKey[:])
	if err != nil {
		return nil, refuseWithCause(CodeMalformed, "invalid ephemeral key in grant", err)
	}
	aead, err := wrapCipher(sk, ephemeral, g.EphemeralKey[:], sk.PubKey().SerializeUncompressed())
	if err != nil {
		return nil, err
	}
	aad, err := g.aad()
	if err != nil {
		return nil, err
	}
	sealed := append(g.Nonce[:], g.Ciphertext[:]...)
	key, err := aead.Open(nil, nil, sealed, aad)
	if err != nil {
		return nil, refuse(CodeUnwrapFailed, "the grant cannot be opened with this key")
	}
	return hold(g.Descriptor, key), nil
}
