package keysmith

import (
	"bytes"
	"context"
	"crypto/hkdf"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"sync"
)

const (
	keySize = 32

	infoGroupKey   = "foc/acl/group-key/v2"
	infoCommitment = "foc/kc/v2"
)

func deriveKey(secret, salt []byte, info string, size int) ([]byte, error) {
	return hkdf.Key(sha256.New, secret, salt, info, size)
}

type deriveOptions struct {
	commitment      *Commitment
	password        []byte
	hasPassword     bool
	legacyUnicode15 bool
	verifySigner    *bool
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

// WithVerifySigner overrides the repeated signature check. Only disable it
// without a commitment if the signer is known to be deterministic. Owner
// and commitment checks always run.
func WithVerifySigner(verify bool) DeriveOption {
	return func(o *deriveOptions) { o.verifySigner = &verify }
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
// An error returned by signer is returned unchanged. The other errors are
// [*Error] values: [ErrMalformed] for a refused password, before anything is
// signed; [ErrNonDeterministicSigner], [ErrInvalidSignature] and
// [ErrWrongSigner] for the signature; [ErrCommitmentMismatch] for a key that
// is not the one recorded.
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
	verify := o.commitment == nil
	if o.verifySigner != nil {
		verify = *o.verifySigner
	}
	if verify {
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
	return &GroupKey{ref: ref, commitment: commitment, secret: &groupSecret{key: (*[keySize]byte)(key)}}, nil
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

// GroupKey is one group key: the secret that every piece key under it is
// derived from. It is safe for concurrent use and must not be copied.
//
// The zero value holds no key and behaves as a destroyed one.
type GroupKey struct {
	_          noCopy
	ref        GroupKeyRef
	commitment Commitment
	secret     *groupSecret
}

// groupSecret is shared by every copy of a GroupKey, so destroying one
// destroys them all.
type groupSecret struct {
	mu  sync.RWMutex
	key *[keySize]byte
}

// noCopy makes go vet report a GroupKey that is copied.
type noCopy struct{}

func (*noCopy) Lock()   {}
func (*noCopy) Unlock() {}

// Ref returns the owner and id the key was derived for.
func (k *GroupKey) Ref() GroupKeyRef {
	return k.ref
}

// Commitment returns the public commitment to the key.
func (k *GroupKey) Commitment() Commitment {
	return k.commitment
}

// Destroy overwrites the key. Afterwards the methods that need the key
// return [ErrKeyDestroyed]; Ref, Commitment and DataSetMetadata keep working.
//
// Destroy is best effort: copies of the key, and of the values it was derived
// from, may remain elsewhere in memory.
func (k *GroupKey) Destroy() {
	if k != nil {
		k.secret.destroy()
	}
}

func (s *groupSecret) destroy() {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.key != nil {
		clear(s.key[:])
		s.key = nil
	}
}

// Format prints a placeholder instead of the key.
func (k *GroupKey) Format(f fmt.State, _ rune) {
	_, _ = io.WriteString(f, "GroupKey(redacted)")
}

// withKey calls fn with the key, which fn must not keep or modify.
func (s *groupSecret) withKey(fn func(key []byte) error) error {
	if s == nil {
		return ErrKeyDestroyed
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.key == nil {
		return ErrKeyDestroyed
	}
	return fn(s.key[:])
}
