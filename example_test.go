package keysmith_test

import (
	"bytes"
	"context"
	"encoding/hex"
	"fmt"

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
	check := func(err error) {
		if err != nil {
			panic(err)
		}
	}
	ctx := context.Background()
	// The first Anvil development key. It is public: never use it for
	// anything of value.
	privateKey, err := hex.DecodeString("ac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80")
	check(err)
	key := secp256k1.PrivKeyFromBytes(privateKey)
	clear(privateKey)
	defer key.Zero()
	signer := walletSigner(key)
	owner, err := keysmith.ParseAddress("0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266")
	check(err)
	// A new group key takes its id from keysmith.NewGroupKeyID.
	id, err := keysmith.ParseGroupKeyID("0x00112233445566778899aabbccddeeff")
	check(err)

	// Create the group key, and record its metadata on the data set that
	// will hold its pieces.
	groupKey, err := keysmith.DeriveGroupKey(ctx, signer, keysmith.GroupKeyRef{Owner: owner, GroupKeyID: id})
	check(err)
	dataSetMetadata := groupKey.DataSetMetadata()
	fmt.Println(dataSetMetadata[keysmith.CommitmentKey])

	// Write: every piece gets a fresh key. Encrypt the piece with pieceKey
	// and store appMetadata in the app_metadata header of its envelope.
	pieceKey, labels, err := groupKey.NewPiece(keysmith.GroupPath{})
	groupKey.Destroy()
	check(err)
	defer clear(pieceKey)
	appMetadata := labels.AppMetadata()

	// This piece is in its original data set.
	read, err := keysmith.ParsePieceLabels(appMetadata)
	check(err)
	id, hasID, err := keysmith.GroupKeyIDOf(dataSetMetadata)
	check(err)
	commitment, hasCommitment, err := keysmith.CommitmentOf(dataSetMetadata)
	check(err)
	if !hasID || id != read.GroupKeyID || !hasCommitment {
		panic("the data set has no matching group key commitment")
	}
	reopened, err := keysmith.DeriveGroupKey(ctx, signer,
		keysmith.GroupKeyRef{Owner: owner, GroupKeyID: read.GroupKeyID}, keysmith.WithCommitment(commitment))
	check(err)
	defer reopened.Destroy()
	samePieceKey, err := reopened.OpenPiece(read)
	check(err)
	defer clear(samePieceKey)
	fmt.Println(bytes.Equal(pieceKey, samePieceKey))

	// Output:
	// v2.577089220f63dc662b4fc4a60abe1b48
	// true
}
