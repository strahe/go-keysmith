# go-keysmith

[![CI](https://github.com/strahe/go-keysmith/actions/workflows/ci.yml/badge.svg)](https://github.com/strahe/go-keysmith/actions/workflows/ci.yml)
[![Go Reference](https://pkg.go.dev/badge/github.com/strahe/go-keysmith.svg)](https://pkg.go.dev/github.com/strahe/go-keysmith)
[![License](https://img.shields.io/badge/license-Apache--2.0%20OR%20MIT-blue)](#license)

Go port of [`@filoz/keysmith`](https://github.com/FilOzone/synapse-sdk/tree/master/packages/keysmith) for Filecoin Onchain Cloud.

go-keysmith derives encryption keys from a wallet signature and an optional password, shares keys with other wallets, and signs and verifies requests to read restricted data. A Filecoin Encryption Envelope (FEE) implementation such as [go-fee](https://github.com/filecoin-project/go-fee) encrypts the data.

## Status

Version 0: the API may change between minor versions. The code has not been independently audited.

## Compatibility

go-keysmith implements format 2 as defined by `@filoz/keysmith` 0.3.1 ([synapse-sdk@3d9b58b](https://github.com/FilOzone/synapse-sdk/tree/3d9b58b3a495ddc988d3d336acf2bd36267a7265/packages/keysmith)). For the same wallet, group key id, normalized password, group path and salt it derives the same keys as the TypeScript package, and the two read each other's labels and data set metadata.

- The tests check [upstream vectors and fixed Go samples](testdata) and recover pieces written by either implementation.
- The keys derived for format 2 do not change between releases, and whatever a tagged release reads, later releases read too.
- Passwords use Unicode 17 NFC on all supported Go versions. To recover an older key, pass `WithPassword(original)` and `WithCommitment(recorded)`. If the commitment is unavailable, use `WithPassword(original)` with `WithLegacyUnicode15()` only for Unicode 15 recovery and authenticate existing ciphertext before trusting the result.
- `Grant.Info` uses string field names. Nested maps use `ByteStringKey` for binary keys. A field containing an array or map key is preserved as `RawGrantField`, the canonical CBOR bytes of that field's value. The decoder accepts up to 64 nesting levels and 131,072 entries per container. Keep extension names distinct from grant fields for round trips through TypeScript.
- Data written by `@filoz/keysmith` 0.1.0 (format 1) is refused, and so is a piece written by `@filoz/keysmith` 0.2 under a group path that 0.3.0 no longer allows.

## Install

```sh
go get github.com/strahe/go-keysmith
```

Requires Go 1.26 or later.

## Owner workflow

The owner's wallet must sign deterministically with secp256k1 (RFC 6979). Implement `keysmith.Signer` using `req.Digest()` for a local key or `req.TypedData()` for an EIP-712 wallet. Smart contract wallets, randomized signatures and personal message signing cannot derive group keys. Treat the `GroupKey` signature as a secret. Never store or log it.

```go
ctx := context.Background()
ref := keysmith.GroupKeyRef{Owner: owner, GroupKeyID: keysmith.NewGroupKeyID()}

groupKey, err := keysmith.DeriveGroupKey(ctx, signer, ref)
if err != nil {
	return err
}
defer groupKey.Destroy()
dataSetMetadata := groupKey.DataSetMetadata()

pieceKey, labels, err := groupKey.NewPiece(keysmith.GroupPath{})
if err != nil {
	return err
}
defer clear(pieceKey)
appMetadata := labels.AppMetadata()
```

Record `dataSetMetadata` on the data set. Call `NewPiece` for each encryption, including retries. Encrypt with `pieceKey` and store `appMetadata` in the FEE envelope's `app_metadata` header. Group paths are public. Use opaque group IDs if names would reveal sensitive information.

Run the [go-fee example](examples/go-fee/main.go) from a checkout to encrypt a piece, discard the keys and recover the original plaintext with a public test wallet.

```sh
cd examples/go-fee
go run .
```

### Recover a piece

1. Read the envelope's `app_metadata` with `ParsePieceLabels`. Use the expected owner and `labels.GroupKeyID` to form the `GroupKeyRef`. A copy may be in a data set with a different group key.
2. Call `DeriveGroupKey` with the original wallet and, if applicable, `WithPassword`. Pass a trusted data set commitment with `WithCommitment` only if `GroupKeyIDOf` matches the envelope's ID. If the commitment check fails, stop.
3. Call `groupKey.OpenPiece(labels)` and authenticate the ciphertext with FEE before trusting the data. This is especially important when no matching commitment is available.

Use keyed `PieceLabels` literals when omitting the owner. Use `NewPieceLabels` to specify an owner explicitly, including the zero address. Positional literals are unsupported.

## Share a key

A `Grant` wraps a key for one recipient. A `ClaimChain` authorizes the recipient to fetch data from a storage provider. Send both to the recipient as a `Delivery`. A bare grant does not establish the sender's identity.

An EIP-712 signer can sign claims and read requests. To open a delivery, the recipient also needs direct access to the 32-byte secp256k1 private key for the bearer address. If the wallet only offers signing, use a dedicated recipient account. Keep the main wallet's private key in the wallet.

1. The recipient supplies their wallet address and the public key returned by `AgreementPublicKey`.
2. The owner calls `GroupKey.IssueClaim` for that address. A holder with permission to delegate can use `HeldKey.Delegate` to narrow the scope. Both return a chain and a key for its final node.
3. Call `HeldKey.WrapTo` with the recipient's agreement public key and encode the chain and grant with `Delivery.MarshalBinary`.

A root key covers all its pieces, including ungrouped ones. The key for `team` can read and write within that group and its descendants. A single piece key can only read the piece identified by its salt.

Claims cannot be revoked early. To allow for clock skew, `VerifyPresentation` may accept a previously signed request up to 60 seconds after the claim expires. Recipients can still decrypt copies with keys they already hold. To exclude a recipient from future data, encrypt it under a new group key that they do not hold.

See the [sharing example](sharing_example_test.go) for a complete exchange using local wallets.

## Fetch a restricted piece

When a delegation narrows a group to one piece, checking that the piece belongs to the group requires its envelope labels.

1. Call `InspectDelivery` with the recipient's address, the delivery bytes and the current time. Check the expected owner, group key id and network. `UncheckedLinks` lists the links that still need labels.
2. If the chain has not expired, call its `AuthorizationHeader` method with the recipient's signer and the requested binary CID. Send the resulting `FOC-Grant` value in the `Authorization` header. Keep the delivery private.
3. Parse the downloaded envelope's labels with `ParsePieceLabels`. Call `OpenDelivery` with the recipient's private key, the delivery bytes and `OpenOptions{Piece: labels.ClaimLabels()}`. Use `opened.Key.OpenPiece(labels)` to derive the key for authenticated FEE decryption.

Use a single CID for ordinary downloads. `ScopeAuthorizationHeader` lets anyone who sees the header fetch **every piece the chain covers** until it expires. Use it only when the recipient may read the entire scope.

## Security

Use `OpenPieceWithLegacyZeroOwner` only for recovering old local data where the zero address meant no owner. Authorization distinguishes the zero address from an absent owner.

The [package documentation](https://pkg.go.dev/github.com/strahe/go-keysmith) states what the package requires of a caller.

To report a vulnerability, see [SECURITY.md](https://github.com/strahe/go-keysmith/blob/main/.github/SECURITY.md).

The vector files in `testdata` contain the well-known Anvil and Hardhat development private keys of accounts 0 to 4. They are public: never use them for anything of value.

## Contributing

See [CONTRIBUTING.md](https://github.com/strahe/go-keysmith/blob/main/.github/CONTRIBUTING.md).

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or [MIT license](LICENSE-MIT) at your option.

Unicode data is distributed under the [Unicode License](internal/nfc/LICENSE-UNICODE).

go-keysmith is a port of [`@filoz/keysmith`](https://github.com/FilOzone/synapse-sdk/tree/master/packages/keysmith) from FilOzone/synapse-sdk, Copyright (c) its authors and contributors, licensed under Apache-2.0 OR MIT. `testdata/vectors.json` and `testdata/claims-vectors.json` are unmodified copies from that package.
