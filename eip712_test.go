package keysmith

import (
	"context"
	"encoding/hex"
	"reflect"
	"testing"
)

func TestDomainSeparator(t *testing.T) {
	const want = "600ac060fc1e8108d7641090bc17bbfedcd465fe84f93ac6b0ef67c29f491b92"
	if got := hex.EncodeToString(domainSeparator); got != want {
		t.Fatalf("domain separator %s, want %s", got, want)
	}
}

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
