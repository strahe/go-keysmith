package keysmith

import (
	"context"
	"errors"
	"reflect"
	"testing"
)

func TestGroupKeyWalletRequest(t *testing.T) {
	_, ref := owner(t)
	var want groupKeyVector
	vector(t, "groupKey", &want)
	sig, _ := ownerSignature(t)
	wallet := SignerFunc(func(_ context.Context, req SignRequest) ([]byte, error) {
		data := req.TypedData()
		fields := []TypedField{{"owner", "address"}, {"groupKeyId", "bytes16"}}
		if req.PrimaryType() != "GroupKey" || data.PrimaryType != "GroupKey" || data.Domain["name"] != "Filecoin Encryption" || data.Domain["version"] != "2" ||
			!reflect.DeepEqual(data.Types["GroupKey"], fields) || data.Message["owner"] != ref.Owner.String() || data.Message["groupKeyId"] != ref.GroupKeyID.String() {
			t.Fatal("unexpected typed message")
		}
		return sig, nil
	})
	k, err := DeriveGroupKey(t.Context(), wallet, ref)
	if err != nil {
		t.Fatal(err)
	}
	assertKey(t, k, want.GroupKey, want.Commitment)
	if ok, err := MatchesCommitment(k.secret.key[:], want.Commitment); err != nil || !ok {
		t.Fatalf("match: %v, %v", ok, err)
	}
	if ok, err := MatchesCommitment(k.secret.key[:], Commitment{}.String()); err != nil || ok {
		t.Fatalf("mismatch: %v, %v", ok, err)
	}
	_, err = MatchesCommitment(k.secret.key[:], "bad")
	assertRefused(t, err, CodeMalformed)
	_, err = ComputeCommitment(k.secret.key[:31])
	assertRefused(t, err, CodeMalformed)
}

func TestSignerChecksAndCancellation(t *testing.T) {
	wallet, ref := owner(t)
	first, err := DeriveGroupKey(t.Context(), wallet, ref, WithVerifySigner(false))
	if err != nil || wallet.calls != 1 {
		t.Fatalf("single prompt: %d %v", wallet.calls, err)
	}
	wallet.calls = 0
	_, err = DeriveGroupKey(t.Context(), wallet, ref, WithCommitment(first.Commitment()), WithVerifySigner(true))
	if err != nil || wallet.calls != 2 {
		t.Fatalf("double prompt: %d %v", wallet.calls, err)
	}
	_, err = DeriveGroupKey(t.Context(), wallet, ref, WithCommitment(Commitment{}), WithVerifySigner(false))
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
