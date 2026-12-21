package keysmith

import (
	"bytes"
	"context"
	"crypto/hkdf"
	"crypto/sha256"
	"errors"
	"strings"
)

const (
	keySize = 32

	infoGroupKey   = "foc/acl/group-key/v2"
	infoGroup      = "foc/acl/group/v2"
	infoCommitment = "foc/kc/v2"
)

func deriveKey(secret, salt []byte, info string, size int) ([]byte, error) {
	return hkdf.Key(sha256.New, secret, salt, info, size)
}

type deriveOptions struct {
	commitment             *Commitment
	password               []byte
	hasPassword            bool
	legacyUnicode15        bool
	checkSignerDeterminism *bool
}

// DeriveOption configures [DeriveGroupKey].
type DeriveOption func(*deriveOptions)

// WithCommitment checks the key against a trusted, recorded commitment. For
// password-protected keys it also checks the original password under Unicode
// 15 if the Unicode 17 result differs and the older spelling can match.
// Both checks use the same wallet signature.
func WithCommitment(c Commitment) DeriveOption {
	return func(o *deriveOptions) { o.commitment = &c }
}

// WithSignerDeterminismCheck controls whether to sign twice and compare
// the signatures. Only disable it without a commitment if the signer is
// known to be deterministic. The owner and any supplied commitment are
// always checked.
func WithSignerDeterminismCheck(check bool) DeriveOption {
	return func(o *deriveOptions) { o.checkSignerDeterminism = &check }
}

// WithPassword protects the group key with a password in addition to the
// wallet signature. The password must be non-empty, valid UTF-8. It is read
// when DeriveGroupKey runs and is not modified: clear it only after
// DeriveGroupKey returns.
//
// A lost password cannot be recovered, and neither can the group key. Any
// password derives some key: only a recorded commitment tells the right
// password from a wrong one, so reopen a protected group key with both
// WithPassword and [WithCommitment].
//
// The password is normalized to Unicode 17 NFC. Pass the original UTF-8
// bytes, including when reopening an older key.
//
// Each derivation with a password uses 64 MiB of memory.
func WithPassword(password []byte) DeriveOption {
	return func(o *deriveOptions) {
		o.password = password
		o.hasPassword = true
	}
}

// WithLegacyUnicode15 reopens a key created using Unicode 15 when no
// commitment is available. Use it only with [WithPassword] and without
// [WithCommitment]. Authenticate existing ciphertext before trusting the
// result. Never use this option for a new key.
func WithLegacyUnicode15() DeriveOption {
	return func(o *deriveOptions) { o.legacyUnicode15 = true }
}

// DeriveGroupKey asks signer to sign for the group key named by ref and
// derives the key from the signature.
//
// By default, without [WithCommitment] the signer signs twice and the signatures are
// compared, which catches a non-deterministic signer before any data depends
// on the key. Pass the recorded commitment on every later call.
//
// DeriveGroupKey returns signer and context errors unchanged. Validation
// failures return [*Error] values. Invalid password options are rejected
// before signing.
func DeriveGroupKey(ctx context.Context, signer Signer, ref GroupKeyRef, opts ...DeriveOption) (*GroupKey, error) {
	var o deriveOptions
	for _, opt := range opts {
		if opt != nil {
			opt(&o)
		}
	}
	password, legacy, err := o.passwordForms()
	if err != nil {
		return nil, err
	}
	defer clear(password)
	defer clear(legacy)

	req := ref.Message()
	digest := req.Digest()
	first, err := signMessage(ctx, signer, req)
	if err != nil {
		return nil, err
	}
	sig := bytes.Clone(first)
	defer clear(sig)
	checkDeterminism := o.commitment == nil
	if o.checkSignerDeterminism != nil {
		checkDeterminism = *o.checkSignerDeterminism
	}
	if checkDeterminism {
		second, err := signMessage(ctx, signer, req)
		if err != nil {
			return nil, err
		}
		if !bytes.Equal(sig, second) {
			return nil, refuse(CodeNonDeterministicSigner,
				"signing the same message twice gave different signatures; a signer that is not deterministic (RFC 6979) cannot root a group key")
		}
	}

	var rs [signatureSize]byte
	defer clear(rs[:])
	if err := canonicalSignature(&rs, sig); err != nil {
		return nil, err
	}
	if err := assertSignedBy(ref.Owner, digest[:], &rs); err != nil {
		return nil, err
	}
	key, err := deriveFromSignature(ctx, ref, rs[:], digest[:], password, o.commitment)
	if legacy != nil && errors.Is(err, ErrCommitmentMismatch) {
		return deriveFromSignature(ctx, ref, rs[:], digest[:], legacy, o.commitment)
	}
	return key, err
}

func deriveFromSignature(ctx context.Context, ref GroupKeyRef, rs, digest, password []byte, expected *Commitment) (*GroupKey, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	var salt []byte
	if password != nil {
		salt = passwordSalt(password, digest)
		defer clear(salt)
		if err := ctx.Err(); err != nil {
			return nil, err
		}
	}
	key, err := deriveKey(rs, salt, infoGroupKey, keySize)
	if err != nil {
		return nil, err
	}
	commitment, err := ComputeCommitment(key)
	if err != nil {
		clear(key)
		return nil, err
	}
	if expected != nil && commitment != *expected {
		clear(key)
		cause := "the group key may need a password"
		if password != nil {
			cause = "the password is wrong, or this group key has none"
		}
		return nil, refuse(CodeCommitmentMismatch,
			"the derived key does not match the recorded commitment: "+cause+
				"; or the signer is not deterministic, or the commitment belongs to another group key")
	}
	return &GroupKey{ref: ref, commitment: commitment, secret: newGroupSecret(key)}, nil
}

// MatchesCommitment checks a key against a recorded format 2 commitment.
func MatchesCommitment(key []byte, recorded string) (bool, error) {
	want, err := ParseCommitment(recorded)
	if err != nil {
		return false, err
	}
	got, err := ComputeCommitment(key)
	return err == nil && got == want, err
}

// ComputeCommitment returns the public commitment for a 32-byte node key.
func ComputeCommitment(key []byte) (Commitment, error) {
	if len(key) != keySize {
		return Commitment{}, refuse(CodeMalformed, "a node key must be 32 bytes")
	}
	var c Commitment
	b, err := deriveKey(key, nil, infoCommitment, len(c))
	if err != nil {
		return c, err
	}
	copy(c[:], b)
	return c, nil
}

// DeriveGroup returns an independent key for the given group.
func (k *GroupKey) DeriveGroup(group GroupPath) (*HeldKey, error) {
	if group.IsZero() {
		return nil, refuse(CodeBadGroup, "a group requires a path")
	}
	return k.Holding().WriteTarget(group)
}

// WriteTarget derives an independent holding for an absolute group path.
// The zero path selects the held group itself. A piece cannot be a target.
func (k *HeldKey) WriteTarget(group GroupPath) (*HeldKey, error) {
	var child *HeldKey
	err := k.secret.withKey(func(key []byte) error {
		if _, piece := k.desc.Node.Salt(); piece {
			return refuse(CodeNotCovered, "a piece key cannot write another piece")
		}
		parent, _ := k.desc.Node.Group()
		if group.IsZero() {
			group = parent
		}
		path, ok := relative(parent, group)
		if !ok {
			return refuse(CodeNotCovered, "the target lies outside the held group")
		}
		node, err := groupNode(key, path)
		if err != nil {
			return err
		}
		if path.IsZero() {
			node = bytes.Clone(node)
		}
		child = hold(Descriptor{Ref: k.desc.Ref, Node: GroupNode(group)}, node)
		return nil
	})
	return child, err
}

// groupNode returns the key of group: groupKey itself for the zero group,
// otherwise a new key derived one name at a time.
func groupNode(groupKey []byte, group GroupPath) ([]byte, error) {
	node := groupKey
	if group.IsZero() {
		return node, nil
	}
	for name := range strings.SplitSeq(group.path, "/") {
		next, err := deriveKey(node, nil, infoGroup+name, keySize)
		if &node[0] != &groupKey[0] {
			clear(node)
		}
		if err != nil {
			return nil, err
		}
		node = next
	}
	return node, nil
}
