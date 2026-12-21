// Package keysmith derives the encryption keys of Filecoin Onchain Cloud data
// from a wallet signature. It is a Go port of format 2 of @filoz/keysmith
// and derives the same keys.
//
// A wallet owns any number of group keys, each named by a [GroupKeyRef]. The
// wallet signs a fixed EIP-712 message for the group key. A [Signer] can
// sign the digest from [SignRequest.Digest] or send the structured message
// from [SignRequest.TypedData] to a wallet. The same signature and optional
// password yield the same group key.
// Every piece of data then gets its own key, derived from the group key and a
// random salt. The salt travels with the piece in its labels, so the piece's
// key is derived again from the wallet and the piece.
//
// A [GroupPath] places a piece in a group below the group key, such as
// "admin/finance". Each group has its own key, derived from its parent's.
//
// [HeldKey.WrapTo] shares a root, group or piece key with the holder of
// an [AgreementPublicKey]. The recipient opens it with [Grant.Unwrap].
// A Filecoin Encryption Envelope (FEE) implementation encrypts each piece
// and stores its labels.
//
// # Writing
//
// [DeriveGroupKey] returns the [GroupKey]. Record [GroupKey.DataSetMetadata]
// on every data set that will hold its pieces. For each piece,
// [GroupKey.NewPiece] returns a fresh [PieceKey] and the [PieceLabels] that go
// with it: encrypt the piece with the key, and store
// [PieceLabels.AppMetadata] in the app_metadata header of its FEE envelope.
//
// # Reading
//
// Read the group key's id and commitment from the data set metadata with
// [GroupKeyIDOf] and [CommitmentOf], and derive the group key again with
// [WithCommitment]. For a password-protected key, supply the original bytes
// with [WithPassword]. See [WithLegacyUnicode15] for recovery without a
// recorded commitment. Pass the app_metadata header of a piece's envelope
// to [ParsePieceLabels], then call [GroupKey.OpenPiece] for the piece's key.
//
// # Security
//
// By default [DeriveGroupKey] requests two signatures for a new key and
// one with a recorded commitment. [WithVerifySigner] controls whether to
// repeat the request. The owner and any supplied commitment are always checked.
//
// See [Signer], [WithPassword], [GroupKey.NewPiece], [GroupKey.Destroy]
// and [PieceKey] for the caller's responsibilities.
//
// # Errors
//
// A value the package refuses is reported as an [*Error] with a stable
// [Code].
package keysmith
