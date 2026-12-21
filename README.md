# go-keysmith

[![CI](https://github.com/strahe/go-keysmith/actions/workflows/ci.yml/badge.svg)](https://github.com/strahe/go-keysmith/actions/workflows/ci.yml)
[![Go Reference](https://pkg.go.dev/badge/github.com/strahe/go-keysmith.svg)](https://pkg.go.dev/github.com/strahe/go-keysmith)
[![License](https://img.shields.io/badge/license-Apache--2.0%20OR%20MIT-blue)](#license)

Go port of [`@filoz/keysmith`](https://github.com/FilOzone/synapse-sdk/tree/master/packages/keysmith), the key derivation of Filecoin Onchain Cloud.

go-keysmith derives encryption keys from a wallet signature and an optional password. It reads and writes the labels that let a reader derive each key again. A Filecoin Encryption Envelope (FEE) implementation such as [go-fee](https://github.com/filecoin-project/go-fee) encrypts the data.

## Status

Version 0: the API may change between minor versions. The code has not been independently audited.

## Compatibility

go-keysmith implements format 2 as defined by `@filoz/keysmith` 0.3.1 ([synapse-sdk@3d9b58b](https://github.com/FilOzone/synapse-sdk/tree/3d9b58b3a495ddc988d3d336acf2bd36267a7265/packages/keysmith)). For the same wallet, group key id, normalized password, group path and salt it derives the same keys as the TypeScript package, and the two read each other's labels and data set metadata.

- This is checked against upstream's test vectors, pinned by hash in [`testdata`](testdata).
- The keys derived for format 2 do not change between releases, and whatever a tagged release reads, later releases read too.
- Passwords use Unicode 17 NFC on all supported Go versions. To recover an older key, pass `WithPassword(original)` and `WithCommitment(recorded)`. If the commitment is unavailable, use `WithPassword(original)` with `WithLegacyUnicode15()` only for Unicode 15 recovery and authenticate existing ciphertext before trusting the result.
- Data written by keysmith 0.1.0 (format 1) is refused, and so is a piece written by keysmith 0.2 under a group path that 0.3.0 no longer allows.

## Install

```sh
go get github.com/strahe/go-keysmith
```

Requires Go 1.26 or later.

## Usage

The owner's wallet must sign deterministically with secp256k1 (RFC 6979). Implement `keysmith.Signer` using `req.Digest()` for a local key or `req.TypedData()` for an EIP-712 wallet.

```go
ctx := context.Background()
ref := keysmith.GroupKeyRef{Owner: owner, GroupKeyID: keysmith.NewGroupKeyID()}

// Create the group key, and record its metadata on the data set that will
// hold its pieces.
groupKey, err := keysmith.DeriveGroupKey(ctx, signer, ref)
dataSetMetadata := groupKey.DataSetMetadata()

// Write: every piece gets a fresh key. Encrypt the piece with pieceKey and
// store appMetadata in the app_metadata header of its envelope.
pieceKey, labels, err := groupKey.NewPiece(keysmith.GroupPath{})
appMetadata := labels.AppMetadata()

// Read: derive the group key again from the wallet and the data set
// metadata, then the piece key from the labels in the envelope.
id, hasID, err := keysmith.GroupKeyIDOf(dataSetMetadata)
commitment, hasCommitment, err := keysmith.CommitmentOf(dataSetMetadata)
groupKey, err = keysmith.DeriveGroupKey(ctx, signer,
	keysmith.GroupKeyRef{Owner: owner, GroupKeyID: id}, keysmith.WithCommitment(commitment))
labels, err = keysmith.ParsePieceLabels(appMetadata)
pieceKey, err = groupKey.OpenPiece(labels)
```

Checks of `err`, `hasID` and `hasCommitment` are left out. [`example_test.go`](example_test.go) is the complete program, with a signer for a local key.

## Scope

Supported:

- deriving a group key, with an optional password;
- deriving piece keys, directly under the group key or under a group path;
- writing and reading piece labels and data set metadata;
- wrapping and unwrapping root, group and piece keys for other wallets;
- issuing, delegating, verifying and selecting read claims;
- signing and verifying read requests for a single CID or a grant's scope.

Not supported:

- delivery credentials;
- smart contract wallets, signers with randomized nonces, and wallets that support only personal message signing.

## Security

The [package documentation](https://pkg.go.dev/github.com/strahe/go-keysmith) states what the package requires of a caller.

To report a vulnerability, see [SECURITY.md](SECURITY.md).

The vector files in `testdata` contain the well-known Anvil and Hardhat development private keys of accounts 0 to 4. They are public: never use them for anything of value.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md).

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or [MIT license](LICENSE-MIT) at your option.

go-keysmith is a port of [`@filoz/keysmith`](https://github.com/FilOzone/synapse-sdk/tree/master/packages/keysmith) from FilOzone/synapse-sdk, Copyright (c) its authors and contributors, licensed under Apache-2.0 OR MIT. `testdata/vectors.json` and `testdata/claims-vectors.json` are unmodified copies from that package.
