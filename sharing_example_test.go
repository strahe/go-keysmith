package keysmith_test

import (
	"bytes"
	"context"
	"encoding/hex"
	"fmt"
	"time"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"

	"github.com/strahe/go-keysmith"
)

func ExampleDelivery() {
	check := func(err error) {
		if err != nil {
			panic(err)
		}
	}
	ctx := context.Background()
	now := time.Now()
	const network = 314159

	// Public Anvil development accounts. Never use them for real data.
	owner, err := keysmith.ParseAddress("0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266")
	check(err)
	ownerKey, err := hex.DecodeString("ac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80")
	check(err)
	reader, err := keysmith.ParseAddress("0x70997970C51812dc3A010C7d01b50e0d17dc79C8")
	check(err)
	readerKey, err := hex.DecodeString("59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d")
	check(err)
	publicKey, err := keysmith.AgreementPublicKey(readerKey)
	check(err)

	// The owner shares the reports subtree with one reader, without delegation.
	signer := walletSigner(secp256k1.PrivKeyFromBytes(ownerKey))
	ref := keysmith.GroupKeyRef{Owner: owner, GroupKeyID: keysmith.NewGroupKeyID()}
	root, err := keysmith.DeriveGroupKey(ctx, signer, ref)
	check(err)
	defer root.Destroy()
	group, err := keysmith.ParseGroupPath("team/reports")
	check(err)
	original, labels, err := root.NewPiece(group)
	check(err)
	defer clear(original)
	chain, held, err := root.IssueClaim(ctx, signer, keysmith.RootClaimOptions{
		ClaimSpec: keysmith.ClaimSpec{Node: keysmith.GroupNode(group), Bearer: reader, Now: now},
		ChainID:   network, Expires: now.Add(time.Hour),
	})
	check(err)
	defer held.Destroy()
	grant, err := held.WrapTo(publicKey)
	check(err)
	delivery, err := (keysmith.Delivery{Chain: chain, Grant: grant}).MarshalBinary()
	check(err)

	// The reader checks the delivery and signs for the binary CID in the URL.
	info, err := keysmith.InspectDelivery(reader, delivery, now)
	check(err)
	if info.Expired || info.Chain.Ref != ref || info.Chain.ChainID != network {
		panic("expired or unexpected delivery")
	}
	cid, err := hex.DecodeString("015591202233045cbb956831a8e247ed06f7f293fadf1a1b646bec8542ac6a4cd2292913636927")
	check(err)
	bearer := walletSigner(secp256k1.PrivKeyFromBytes(readerKey))
	req, err := info.Chain.SignPieceRequest(ctx, bearer, cid, now.Add(time.Minute), now)
	check(err)
	payload, err := (keysmith.Presentation{Chain: info.Chain, Request: req}).MarshalBinary()
	check(err)

	// The provider checks the presentation against its stored labels.
	_, err = keysmith.VerifyPresentation(payload, keysmith.VerifyOptions{
		ChainID: network, Now: now, PieceCID: cid, Piece: labels.ClaimLabels(),
	})
	check(err)

	// The reader uses the downloaded labels to recover the key for FEE.
	opened, err := keysmith.OpenDelivery(readerKey, delivery, keysmith.OpenOptions{Piece: labels.ClaimLabels(), Now: now})
	check(err)
	defer opened.Key.Destroy()
	recovered, err := opened.Key.OpenPiece(labels)
	check(err)
	defer clear(recovered)
	fmt.Println(bytes.Equal(original, recovered))
	// Output: true
}
