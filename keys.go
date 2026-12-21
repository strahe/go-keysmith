package keysmith

import (
	"bytes"
	"fmt"
	"io"
	"sync"
)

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

// HeldKey is a key together with the node it can open. Its zero value
// behaves as a destroyed key. Methods are safe for concurrent use.
type HeldKey struct {
	desc   Descriptor
	secret *groupSecret
}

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

// Format prints a placeholder instead of the key.
func (k *GroupKey) Format(f fmt.State, _ rune) {
	_, _ = io.WriteString(f, "GroupKey(redacted)")
}

// Descriptor returns the public identity of the root node.
func (k *GroupKey) Descriptor() Descriptor { return Descriptor{Ref: k.ref} }

// Holding views the root as a held key. Destroying either destroys both.
func (k *GroupKey) Holding() *HeldKey {
	return &HeldKey{desc: k.Descriptor(), secret: k.secret}
}

// NewHeldKey copies a 32-byte node key. The caller must know its descriptor.
// Use authenticated delivery to check a key received from someone else.
func NewHeldKey(desc Descriptor, key []byte) (*HeldKey, error) {
	if len(key) != keySize {
		return nil, refuse(CodeMalformed, "a node key must be 32 bytes")
	}
	return hold(desc, bytes.Clone(key)), nil
}

func hold(desc Descriptor, owned []byte) *HeldKey {
	return &HeldKey{desc: desc, secret: newGroupSecret(owned)}
}

// Descriptor returns the identity and scope of this node.
func (k *HeldKey) Descriptor() Descriptor { return k.desc }

// Destroy wipes the node key. Independently derived children remain usable.
func (k *HeldKey) Destroy() {
	if k != nil {
		k.secret.destroy()
	}
}

// Format hides the key and its labels.
func (HeldKey) Format(f fmt.State, _ rune) {
	_, _ = io.WriteString(f, "HeldKey(redacted)")
}

// KeyBytes returns an independent copy of the secret. Clear it after use.
func (k *HeldKey) KeyBytes() ([]byte, error) {
	var out []byte
	err := k.secret.withKey(func(key []byte) error { out = bytes.Clone(key); return nil })
	return out, err
}

// Commitment returns the public commitment of the held node.
func (k *HeldKey) Commitment() (Commitment, error) {
	var c Commitment
	err := k.secret.withKey(func(key []byte) (err error) { c, err = ComputeCommitment(key); return err })
	return c, err
}

// groupSecret shares a single key and its lifetime across all views.
type groupSecret struct {
	mu  sync.RWMutex
	key *[keySize]byte
}

func newGroupSecret(owned []byte) *groupSecret {
	return &groupSecret{key: (*[keySize]byte)(owned)}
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

// noCopy makes go vet report a GroupKey that is copied.
type noCopy struct{}

func (*noCopy) Lock()   {}
func (*noCopy) Unlock() {}
