package keysmith

import (
	"bytes"
	"encoding/json"
	"testing"
	"time"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"
)

type claimVectors struct {
	Now         int64
	RootExpires int64
	ChainID     uint64 `json:"chainId,string"`
	Keys        map[string]struct{ PrivateKey string }
	Digests     []struct {
		Hash      string
		Signature string
		Message   struct {
			Node     string
			PieceCID string
			Expires  int64 `json:"expires,string"`
		}
	}
}

func readClaimVectors(t *testing.T, v any) {
	t.Helper()
	if err := json.Unmarshal(readVectorFile(t, claimsVectorsFile, claimsVectorsHash), v); err != nil {
		t.Fatal(err)
	}
}

func (v claimVectors) wallet(t *testing.T, name string) *walletSigner {
	t.Helper()
	return &walletSigner{key: secp256k1.PrivKeyFromBytes(unhex(t, v.Keys[name].PrivateKey))}
}

func (v claimVectors) checkDigest(t *testing.T, i int, req SignRequest, sig [65]byte) {
	t.Helper()
	hash := req.Digest()
	if !bytes.Equal(hash[:], unhex(t, v.Digests[i].Hash)) || !bytes.Equal(sig[:], unhex(t, v.Digests[i].Signature)) {
		t.Fatalf("digest or signature differs from upstream case %d", i)
	}
}

func (v claimVectors) example(t *testing.T) ClaimChain {
	t.Helper()
	now := time.Unix(v.Now, 0)
	a, b := v.wallet(t, "A"), v.wallet(t, "B")
	issuer, _ := owner(t)
	root := ownerKey(t)
	defer root.Destroy()
	c, h, err := root.IssueClaim(t.Context(), issuer, RootClaimOptions{
		ChainID: v.ChainID, Expires: time.Unix(v.RootExpires, 0),
		ClaimSpec: ClaimSpec{Bearer: addressOf(a.key.PubKey()), MaxDepth: 1, Now: now},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer h.Destroy()
	node, err := ParseNode(v.Digests[1].Message.Node)
	if err != nil {
		t.Fatal(err)
	}
	c, child, err := h.Delegate(t.Context(), a, c, ClaimSpec{Node: node, Bearer: addressOf(b.key.PubKey()), Now: now})
	if err != nil {
		t.Fatal(err)
	}
	child.Destroy()
	return c
}

func TestGrantDigestVectors(t *testing.T) {
	var v claimVectors
	readClaimVectors(t, &v)
	chain := v.example(t)
	for i, link := range chain.Links {
		v.checkDigest(t, i, chain.grantMessage(link), link.Signature)
	}
}

func TestClaimBoundsBeforeSigning(t *testing.T) {
	wallet, ref := owner(t)
	root := ownerKey(t)
	defer root.Destroy()
	now := time.Unix(2, 0)
	for _, opts := range []RootClaimOptions{
		{ChainID: maxSafeInteger + 1, Expires: now.Add(time.Hour)},
		{Expires: time.Unix(maxSafeInteger+1, 0)},
		{Expires: time.Unix(-1, 0)},
	} {
		opts.Now = now
		opts.Bearer = ref.Owner
		_, _, err := root.IssueClaim(t.Context(), wallet, opts)
		assertRefused(t, err, CodeMalformed)
	}
	if wallet.calls != 0 {
		t.Fatal("invalid inputs reached the signer")
	}
}
