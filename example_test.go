package keysmith_test

import (
	"bytes"
	"context"
	"encoding/hex"
	"fmt"
	"log"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/decred/dcrd/dcrec/secp256k1/v4/ecdsa"

	"github.com/strahe/go-keysmith"
)

// walletSigner signs deterministically (RFC 6979) and returns r || s || v.
func walletSigner(key *secp256k1.PrivateKey) keysmith.Signer {
	return keysmith.SignerFunc(func(_ context.Context, req keysmith.SignRequest) ([]byte, error) {
		digest := req.Digest()
		sig := ecdsa.SignCompact(key, digest[:], false)
		return append(sig[1:], sig[0]-27), nil
	})
}

func Example() {
	ctx := context.Background()
	// The first Anvil development key. It is public: never use it for
	// anything of value.
	privateKey, err := hex.DecodeString("ac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80")
	if err != nil {
		log.Fatal(err)
	}
	signer := walletSigner(secp256k1.PrivKeyFromBytes(privateKey))
	owner, err := keysmith.ParseAddress("0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266")
	if err != nil {
		log.Fatal(err)
	}
	// A new group key takes its id from keysmith.NewGroupKeyID.
	id, err := keysmith.ParseGroupKeyID("0x00112233445566778899aabbccddeeff")
	if err != nil {
		log.Fatal(err)
	}

	// Create the group key, and record its metadata on the data set that
	// will hold its pieces.
	groupKey, err := keysmith.DeriveGroupKey(ctx, signer, keysmith.GroupKeyRef{Owner: owner, GroupKeyID: id})
	if err != nil {
		log.Fatal(err)
	}
	dataSetMetadata := groupKey.DataSetMetadata()
	fmt.Println(dataSetMetadata["foc/kc"])

	// Write: every piece gets a fresh key. Encrypt the piece with pieceKey
	// and store appMetadata in the app_metadata header of its envelope.
	pieceKey, labels, err := groupKey.NewPiece(keysmith.GroupPath{})
	if err != nil {
		log.Fatal(err)
	}
	appMetadata := labels.AppMetadata()

	// Read: derive the group key again from the wallet and the data set
	// metadata, then the piece key from the labels in the envelope.
	id, hasID, err := keysmith.GroupKeyIDOf(dataSetMetadata)
	if err != nil {
		log.Fatal(err)
	}
	commitment, hasCommitment, err := keysmith.CommitmentOf(dataSetMetadata)
	if err != nil {
		log.Fatal(err)
	}
	if !hasID || !hasCommitment {
		log.Fatal("the data set records no group key")
	}
	reopened, err := keysmith.DeriveGroupKey(ctx, signer,
		keysmith.GroupKeyRef{Owner: owner, GroupKeyID: id}, keysmith.WithCommitment(commitment))
	if err != nil {
		log.Fatal(err)
	}
	read, err := keysmith.ParsePieceLabels(appMetadata)
	if err != nil {
		log.Fatal(err)
	}
	samePieceKey, err := reopened.OpenPiece(read)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(bytes.Equal(pieceKey, samePieceKey))

	// Output:
	// v2.577089220f63dc662b4fc4a60abe1b48
	// true
}
