package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/decred/dcrd/dcrec/secp256k1/v4/ecdsa"
	"github.com/filecoin-project/go-fee"
	"github.com/strahe/go-keysmith"
)

func main() {
	if err := run(context.Background()); err != nil {
		log.Fatal(err)
	}
	fmt.Println("Recovered the original plaintext.")
}

func run(ctx context.Context) error {
	// Public Anvil development account. Never use it for real data.
	raw, err := hex.DecodeString("ac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80")
	if err != nil {
		return err
	}
	key := secp256k1.PrivKeyFromBytes(raw)
	clear(raw)
	defer key.Zero()
	owner, err := keysmith.ParseAddress("0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266")
	if err != nil {
		return err
	}
	signer := keysmith.SignerFunc(func(_ context.Context, req keysmith.SignRequest) ([]byte, error) {
		digest := req.Digest()
		sig := ecdsa.SignCompact(key, digest[:], false)
		v := sig[0] - 27
		copy(sig, sig[1:])
		sig[64] = v
		return sig, nil
	})

	plaintext := []byte("Hello, Filecoin!")
	metadata, envelope, err := encrypt(ctx, signer, owner, plaintext)
	if err != nil {
		return err
	}
	recovered, err := decrypt(ctx, signer, owner, metadata, envelope)
	if err != nil {
		return err
	}
	if !bytes.Equal(recovered, plaintext) {
		return errors.New("recovered plaintext differs from the original")
	}
	return nil
}

func encrypt(ctx context.Context, signer keysmith.Signer, owner keysmith.Address, plaintext []byte) (map[string]string, []byte, error) {
	ref := keysmith.GroupKeyRef{Owner: owner, GroupKeyID: keysmith.NewGroupKeyID()}
	root, err := keysmith.DeriveGroupKey(ctx, signer, ref)
	if err != nil {
		return nil, nil, err
	}
	defer root.Destroy()
	key, labels, err := root.NewPiece(keysmith.GroupPath{})
	if err != nil {
		return nil, nil, err
	}
	defer clear(key)
	r, _, err := fee.EncryptWithCEK(bytes.NewReader(plaintext), key, nil, fee.WithAppMetadata(labels.AppMetadata()))
	if err != nil {
		return nil, nil, err
	}
	envelope, err := readAll(r)
	if err != nil {
		return nil, nil, err
	}
	return root.DataSetMetadata(), envelope, nil
}

func decrypt(ctx context.Context, signer keysmith.Signer, owner keysmith.Address, metadata map[string]string, envelope []byte) ([]byte, error) {
	app, err := fee.AppMetadata(bytes.NewReader(envelope), int64(len(envelope)))
	if err != nil {
		return nil, err
	}
	labels, err := keysmith.ParsePieceLabels(app)
	if err != nil {
		return nil, err
	}

	// A copy may live in a different data set. Use a trusted commitment only for the same group key.
	ref := keysmith.GroupKeyRef{Owner: owner, GroupKeyID: labels.GroupKeyID}
	id, hasID, err := keysmith.GroupKeyIDOf(metadata)
	if err != nil {
		return nil, err
	}
	var opts []keysmith.DeriveOption
	if hasID && id == ref.GroupKeyID {
		c, ok, err := keysmith.CommitmentOf(metadata)
		if err != nil {
			return nil, err
		}
		if ok {
			opts = append(opts, keysmith.WithCommitment(c))
		}
	}
	root, err := keysmith.DeriveGroupKey(ctx, signer, ref, opts...)
	if err != nil {
		return nil, err
	}
	defer root.Destroy()
	key, err := root.OpenPiece(labels)
	if err != nil {
		return nil, err
	}
	defer clear(key)
	r, err := fee.DecryptWithCEK(bytes.NewReader(envelope), key)
	if err != nil {
		return nil, err
	}
	return readAll(r)
}

func readAll(r io.Reader) ([]byte, error) {
	data, err := io.ReadAll(r)
	if closer, ok := r.(io.Closer); ok {
		err = errors.Join(err, closer.Close())
	}
	if err != nil {
		return nil, err
	}
	return data, nil
}
