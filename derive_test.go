package keysmith

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"math/big"
	"strings"
	"testing"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/decred/dcrd/dcrec/secp256k1/v4/ecdsa"
)

// walletSigner signs like a wallet holding a secp256k1 key: RFC 6979, r||s||v.
type walletSigner struct {
	key   *secp256k1.PrivateKey
	calls int
}

func (w *walletSigner) Sign(_ context.Context, req SignRequest) ([]byte, error) {
	hash := req.Digest()
	w.calls++
	compact := ecdsa.SignCompact(w.key, hash[:], false)
	return append(compact[1:], compact[0]-27), nil
}

// replaySigner answers each call with the next of its signatures, and the
// last one from then on.
type replaySigner struct {
	sigs  [][]byte
	calls int
}

func (r *replaySigner) Sign(context.Context, SignRequest) ([]byte, error) {
	sig := r.sigs[min(r.calls, len(r.sigs)-1)]
	r.calls++
	return sig, nil
}

type groupKeyVector struct {
	TypedData struct {
		Hash string `json:"hash"`
	} `json:"typedData"`
	GroupKey   string `json:"groupKey"`
	Commitment string `json:"commitment"`
}

// owner returns the vector wallet and the group key it owns.
func owner(t *testing.T) (*walletSigner, GroupKeyRef) {
	t.Helper()
	var wallet struct {
		PrivateKey string `json:"privateKey"`
		Address    string `json:"address"`
	}
	vector(t, "owner", &wallet)
	var id string
	vector(t, "groupKeyId", &id)

	address, err := ParseAddress(wallet.Address)
	if err != nil {
		t.Fatal(err)
	}
	groupKeyID, err := ParseGroupKeyID(id)
	if err != nil {
		t.Fatal(err)
	}
	signer := &walletSigner{key: secp256k1.PrivKeyFromBytes(unhex(t, wallet.PrivateKey))}
	return signer, GroupKeyRef{Owner: address, GroupKeyID: groupKeyID}
}

// ownerSignature returns the vector wallet's signature for its group key.
func ownerSignature(t *testing.T) ([]byte, GroupKeyRef) {
	t.Helper()
	signer, ref := owner(t)
	sig, err := signer.Sign(t.Context(), ref.Message())
	if err != nil {
		t.Fatal(err)
	}
	return sig, ref
}

// highS returns the same signature with s in the upper half of the order.
func highS(sig []byte) []byte {
	var s secp256k1.ModNScalar
	s.SetByteSlice(sig[32:64])
	s.Negate()
	twin := bytes.Clone(sig)
	s.PutBytesUnchecked(twin[32:64])
	twin[64] ^= 1
	return twin
}

func keyHex(k *GroupKey) string {
	return "0x" + hex.EncodeToString(k.secret.key[:])
}

func assertKey(t *testing.T, k *GroupKey, wantKey, wantCommitment string) {
	t.Helper()
	if got := keyHex(k); got != wantKey {
		t.Fatalf("group key %s, want %s", got, wantKey)
	}
	if got := k.Commitment().String(); got != wantCommitment {
		t.Fatalf("commitment %s, want %s", got, wantCommitment)
	}
}

func TestDeriveGroupKeyVector(t *testing.T) {
	var want groupKeyVector
	vector(t, "groupKey", &want)
	signer, ref := owner(t)

	digest := ref.Message().Digest()
	if got := "0x" + hex.EncodeToString(digest[:]); got != want.TypedData.Hash {
		t.Fatalf("digest %s, want %s", got, want.TypedData.Hash)
	}

	key, err := DeriveGroupKey(t.Context(), signer, ref)
	if err != nil {
		t.Fatal(err)
	}
	assertKey(t, key, want.GroupKey, want.Commitment)
	if key.Ref() != ref {
		t.Fatalf("Ref() = %v, want %v", key.Ref(), ref)
	}
	if signer.calls != 2 {
		t.Fatalf("a new group key signed %d times, want 2", signer.calls)
	}

	reopened, err := DeriveGroupKey(t.Context(), signer, ref, WithCommitment(key.Commitment()))
	if err != nil {
		t.Fatal(err)
	}
	assertKey(t, reopened, want.GroupKey, want.Commitment)
	if signer.calls != 3 {
		t.Fatalf("a recorded commitment signed %d times, want 1", signer.calls-2)
	}
}

func TestGroupNodeVector(t *testing.T) {
	var want struct {
		Path string `json:"path"`
		Key  string `json:"key"`
	}
	vector(t, "group", &want)
	key := ownerKey(t)

	path := mustGroup(t, want.Path)
	held, err := key.DeriveGroup(path)
	if err != nil {
		t.Fatal(err)
	}
	defer held.Destroy()
	if desc := held.Descriptor(); desc.Ref != key.Ref() || desc.Node != GroupNode(path) {
		t.Fatal("unexpected holding")
	}
	node, err := held.KeyBytes()
	defer clear(node)
	if err != nil {
		t.Fatal(err)
	}
	if got := "0x" + hex.EncodeToString(node); got != want.Key {
		t.Fatalf("key of group %s is %s, want %s", want.Path, got, want.Key)
	}
}

func TestDeriveGroupKeyWithPassword(t *testing.T) {
	var want struct {
		Password   string `json:"password"`
		GroupKey   string `json:"groupKey"`
		Commitment string `json:"commitment"`
	}
	vector(t, "passwordGroupKey", &want)
	signer, ref := owner(t)

	password := []byte(want.Password)
	key, err := DeriveGroupKey(t.Context(), signer, ref, WithPassword(password))
	if err != nil {
		t.Fatal(err)
	}
	assertKey(t, key, want.GroupKey, want.Commitment)
	if string(password) != want.Password {
		t.Fatal("the caller's password was modified")
	}

	reopened, err := DeriveGroupKey(t.Context(), signer, ref, WithPassword(password), WithCommitment(key.Commitment()))
	if err != nil {
		t.Fatal(err)
	}
	assertKey(t, reopened, want.GroupKey, want.Commitment)
	if signer.calls != 3 {
		t.Fatalf("reopening with the commitment signed %d times, want 1", signer.calls-2)
	}

	_, err = DeriveGroupKey(t.Context(), signer, ref, WithPassword([]byte("wrong")), WithCommitment(key.Commitment()))
	assertRefused(t, err, CodeCommitmentMismatch, want.GroupKey[2:])
	_, err = DeriveGroupKey(t.Context(), signer, ref, WithCommitment(key.Commitment()))
	assertRefused(t, err, CodeCommitmentMismatch)
}

func TestDeriveGroupKeyNormalizesPassword(t *testing.T) {
	signer, ref := owner(t)
	composed, err := DeriveGroupKey(t.Context(), signer, ref, WithPassword([]byte("caf\u00e9")))
	if err != nil {
		t.Fatal(err)
	}
	decomposed, err := DeriveGroupKey(t.Context(), signer, ref, WithPassword([]byte("cafe\u0301")), WithCommitment(composed.Commitment()))
	if err != nil {
		t.Fatalf("the same password in another Unicode spelling: %v", err)
	}
	if keyHex(decomposed) != keyHex(composed) {
		t.Fatal("two spellings of one password derived different keys")
	}
}

func TestDeriveGroupKeyRefusesPasswordBeforeSigning(t *testing.T) {
	refused := map[string][]byte{
		"nil":            nil,
		"empty":          {},
		"lone surrogate": []byte("\xed\xa0\x80"),
		"truncated rune": []byte("caf\xc3"),
	}
	for name, password := range refused {
		t.Run(name, func(t *testing.T) {
			signer, ref := owner(t)
			_, err := DeriveGroupKey(t.Context(), signer, ref, WithPassword(password))
			assertRefused(t, err, CodeMalformed, string(password))
			if signer.calls != 0 {
				t.Fatalf("signed %d times before refusing the password", signer.calls)
			}
		})
	}
}

func TestPasswordNormalization(t *testing.T) {
	for _, tc := range []struct{ input, want string }{
		{"cafe\u0301", "caf\u00e9"},
		{"\ufb01\u00b2", "\ufb01\u00b2"},
		{"a\u034fb", "a\u034fb"},
		{"a" + strings.Repeat("\u0305", 31) + "\u0323", "\u1ea1" + strings.Repeat("\u0305", 31)},
		{"a" + strings.Repeat("\u0301", 100), "\u00e1" + strings.Repeat("\u0301", 99)},
	} {
		input := []byte(tc.input)
		o := deriveOptions{hasPassword: true, password: input, commitment: &Commitment{}}
		got, fallback, err := o.passwordForms()
		if err != nil || string(got) != tc.want || fallback != nil {
			t.Fatalf("normalization mismatch for %q: %v", tc.input, err)
		}
		clear(got)
		if string(input) != tc.input {
			t.Fatal("normalization modified the caller's buffer")
		}
	}
}

func TestUnicode15RecoveryLimit(t *testing.T) {
	for _, n := range []int{30, 31, 100} {
		input := []byte("a\u034fb" + strings.Repeat("\u0305", n))
		o := deriveOptions{hasPassword: true, password: input, legacyUnicode15: true}
		got, _, err := o.passwordForms()
		if n > 30 {
			assertRefused(t, err, CodeMalformed)
		} else if err != nil || !bytes.Equal(input, got) {
			t.Fatalf("legacy boundary: %v", err)
		}
	}
}

func TestDeriveGroupKeyAcceptsEquivalentSignatures(t *testing.T) {
	var want groupKeyVector
	vector(t, "groupKey", &want)
	sig, ref := ownerSignature(t)

	withV := func(v byte) []byte {
		out := bytes.Clone(sig)
		out[64] = v
		return out
	}
	signatures := map[string][]byte{
		"r||s||v":             sig,
		"r||s":                sig[:64],
		"high s":              highS(sig),
		"high s, r||s":        highS(sig)[:64],
		"v of 27 or 28":       withV(sig[64] + 27),
		"v of the other root": withV(sig[64] ^ 1),
		"v of 255":            withV(255),
	}
	for name, signature := range signatures {
		t.Run(name, func(t *testing.T) {
			signer := &replaySigner{sigs: [][]byte{bytes.Clone(signature)}}
			key, err := DeriveGroupKey(t.Context(), signer, ref)
			if err != nil {
				t.Fatal(err)
			}
			assertKey(t, key, want.GroupKey, want.Commitment)
			if !bytes.Equal(signer.sigs[0], signature) {
				t.Fatal("the signer's signature was modified")
			}
		})
	}
}

// The signature carries no recovery id once v is dropped, so the owner check
// has to try both. The two group key ids below need one each.
func TestDeriveGroupKeyRecoversEitherParity(t *testing.T) {
	signer, ref := owner(t)
	other := ref
	other.GroupKeyID[15] = 0

	var parities []byte
	for _, r := range []GroupKeyRef{ref, other} {
		sig, err := signer.Sign(t.Context(), r.Message())
		if err != nil {
			t.Fatal(err)
		}
		parities = append(parities, sig[64])
		if _, err := DeriveGroupKey(t.Context(), &replaySigner{sigs: [][]byte{sig[:64]}}, r); err != nil {
			t.Fatalf("recovery id %d: %v", sig[64], err)
		}
	}
	if parities[0] == parities[1] {
		t.Fatalf("both signatures have recovery id %d: pick another group key id", parities[0])
	}
}

// offCurveR returns an r in [1, n-1] that is not the x coordinate of a point.
func offCurveR(t *testing.T) []byte {
	t.Helper()
	for i := uint16(1); i < 256; i++ {
		var x, y secp256k1.FieldVal
		if !secp256k1.DecompressY(x.SetInt(i), false, &y) {
			r := make([]byte, 32)
			r[31] = byte(i)
			return r
		}
	}
	t.Fatal("no small x is off the curve")
	return nil
}

func TestDeriveGroupKeyRefusesSignatures(t *testing.T) {
	var vectorKey groupKeyVector
	vector(t, "groupKey", &vectorKey)
	recorded, err := ParseCommitment(vectorKey.Commitment)
	if err != nil {
		t.Fatal(err)
	}

	sig, ref := ownerSignature(t)
	order := secp256k1.Params().N
	overflow := new(big.Int).Add(order, big.NewInt(1)).Bytes()
	zero := make([]byte, 32)
	one := append(make([]byte, 31), 1)
	r, s := sig[:32], sig[32:64]
	join := func(parts ...[]byte) []byte { return bytes.Join(parts, nil) }

	stranger, err := secp256k1.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	strangerSig, err := (&walletSigner{key: stranger}).Sign(t.Context(), ref.Message())
	if err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name string
		sig  []byte
		opts []DeriveOption
		code Code
	}{
		{"4 bytes", sig[:4], nil, CodeInvalidSignature},
		{"63 bytes", sig[:63], nil, CodeInvalidSignature},
		{"66 bytes", join(sig, []byte{0}), nil, CodeInvalidSignature},
		{"129 bytes", join(sig, sig[:64]), nil, CodeInvalidSignature},
		{"empty", nil, nil, CodeInvalidSignature},
		{"r is 0", join(zero, s), nil, CodeInvalidSignature},
		{"r is n", join(order.Bytes(), s), nil, CodeInvalidSignature},
		{"r is n+1", join(overflow, s), nil, CodeInvalidSignature},
		{"s is 0", join(r, zero), nil, CodeInvalidSignature},
		{"s is n", join(r, order.Bytes()), nil, CodeInvalidSignature},
		{"s is n+1", join(r, overflow), nil, CodeInvalidSignature},
		{"r is not on the curve", join(offCurveR(t), one), nil, CodeInvalidSignature},
		{"another wallet", strangerSig, nil, CodeWrongSigner},
		{"another wallet with determinism check disabled", strangerSig, []DeriveOption{WithSignerDeterminismCheck(false)}, CodeWrongSigner},
		{"another wallet, checked before the commitment", strangerSig, []DeriveOption{WithCommitment(recorded)}, CodeWrongSigner},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := DeriveGroupKey(t.Context(), &replaySigner{sigs: [][]byte{tc.sig}}, ref, tc.opts...)
			secrets := []string{hex.EncodeToString(r), hex.EncodeToString(s)}
			if len(tc.sig) >= 64 {
				secrets = append(secrets, hex.EncodeToString(tc.sig[:32]), hex.EncodeToString(tc.sig[32:64]))
			}
			assertRefused(t, err, tc.code, secrets...)
		})
	}
}

func TestSignerChecksAndCancellation(t *testing.T) {
	wallet, ref := owner(t)
	first, err := DeriveGroupKey(t.Context(), wallet, ref, WithSignerDeterminismCheck(false))
	if err != nil || wallet.calls != 1 {
		t.Fatalf("single prompt: %d %v", wallet.calls, err)
	}
	wallet.calls = 0
	_, err = DeriveGroupKey(t.Context(), wallet, ref, WithCommitment(first.Commitment()), WithSignerDeterminismCheck(true))
	if err != nil || wallet.calls != 2 {
		t.Fatalf("double prompt: %d %v", wallet.calls, err)
	}
	_, err = DeriveGroupKey(t.Context(), wallet, ref, WithCommitment(Commitment{}), WithSignerDeterminismCheck(false))
	assertRefused(t, err, CodeCommitmentMismatch)

	for _, before := range []bool{true, false} {
		ctx, cancel := context.WithCancel(t.Context())
		if before {
			cancel()
		}
		wallet.calls = 0
		signer := SignerFunc(func(ctx context.Context, req SignRequest) ([]byte, error) {
			cancel()
			return wallet.Sign(ctx, req)
		})
		key, err := DeriveGroupKey(ctx, signer, ref, WithCommitment(Commitment{}), WithPassword([]byte("\U000105d2\u0307")))
		cancel()
		if key != nil || !errors.Is(err, context.Canceled) || before && wallet.calls != 0 || !before && wallet.calls != 1 {
			t.Fatalf("before=%t, calls=%d, err=%v", before, wallet.calls, err)
		}
	}
}

func TestDeriveGroupKeyRefusesNonDeterministicSigner(t *testing.T) {
	sig, ref := ownerSignature(t)
	cases := map[string][][]byte{
		"another encoding of the same signature": {sig, sig[:64]},
		"the high-s twin":                        {sig, highS(sig)},
		"two answers that are not signatures":    {{1, 2, 3, 4}, {5, 6, 7, 8}},
	}
	for name, answers := range cases {
		t.Run(name, func(t *testing.T) {
			signer := &replaySigner{sigs: answers}
			_, err := DeriveGroupKey(t.Context(), signer, ref)
			assertRefused(t, err, CodeNonDeterministicSigner, hex.EncodeToString(sig[:32]), hex.EncodeToString(sig[32:64]))
			if signer.calls != 2 {
				t.Fatalf("signed %d times, want 2", signer.calls)
			}
		})
	}
}

func TestDeriveGroupKeyRefusesAnotherCommitment(t *testing.T) {
	signer, ref := owner(t)
	other := ref
	other.GroupKeyID[15] = 0
	otherKey, err := DeriveGroupKey(t.Context(), signer, other)
	if err != nil {
		t.Fatal(err)
	}
	key, err := DeriveGroupKey(t.Context(), signer, ref)
	if err != nil {
		t.Fatal(err)
	}
	_, err = DeriveGroupKey(t.Context(), signer, ref, WithCommitment(otherKey.Commitment()))
	assertRefused(t, err, CodeCommitmentMismatch, keyHex(key)[2:], keyHex(otherKey)[2:])
}

func TestDeriveGroupKeyReturnsSignerError(t *testing.T) {
	sig, ref := ownerSignature(t)
	errSigner := errors.New("wallet locked")
	for failOn := 1; failOn <= 2; failOn++ {
		calls := 0
		signer := SignerFunc(func(context.Context, SignRequest) ([]byte, error) {
			calls++
			if calls == failOn {
				return nil, errSigner
			}
			return sig, nil
		})
		if _, err := DeriveGroupKey(t.Context(), signer, ref); err != errSigner { //nolint:errorlint // the signer's error must come back as the same value
			t.Fatalf("signer failing on call %d: got %v, want the signer's error", failOn, err)
		}
	}
}

func TestDeriveGroupKeyKeepsItsOwnDigest(t *testing.T) {
	var want groupKeyVector
	vector(t, "groupKey", &want)
	wallet, ref := owner(t)
	signer := SignerFunc(func(ctx context.Context, req SignRequest) ([]byte, error) {
		sig, err := wallet.Sign(ctx, req)
		hash := req.Digest()
		clear(hash[:])
		data := req.TypedData()
		data.Types["GroupKey"][0].Name = "changed"
		clear(data.Message)
		clear(data.Domain)
		return sig, err
	})
	key, err := DeriveGroupKey(t.Context(), signer, ref)
	if err != nil {
		t.Fatal(err)
	}
	assertKey(t, key, want.GroupKey, want.Commitment)
}

func TestDeriveGroupKeyIgnoresNilOption(t *testing.T) {
	signer, ref := owner(t)
	if _, err := DeriveGroupKey(t.Context(), signer, ref, nil); err != nil {
		t.Fatal(err)
	}
}
