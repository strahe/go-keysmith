// Package keysmith derives and shares encryption keys and authorizes reads
// of Filecoin Onchain Cloud data. It implements format 2 of @filoz/keysmith.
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
// Pass the envelope's app_metadata to [ParsePieceLabels]. Derive the group
// key again with the expected owner and the group key id from the labels.
// If [GroupKeyIDOf] returns that same id, pass the trusted commitment from
// [CommitmentOf] to [WithCommitment] when available. For a password-protected
// key, supply the original bytes with [WithPassword]. See [WithLegacyUnicode15]
// for recovery without a recorded commitment. Call [GroupKey.OpenPiece] for
// the piece's key and authenticate the ciphertext with FEE.
//
// # Sharing and read authorization
//
// For decryption alone, share a [HeldKey] with [HeldKey.WrapTo] and
// [Grant.Unwrap]. A [Delivery] pairs the grant with a [ClaimChain] from
// [GroupKey.IssueClaim] or [HeldKey.Delegate]. [InspectDelivery] checks the
// chain before download. [OpenDelivery] completes any deferred checks and
// unwraps the key. An expired delivery can still decrypt existing data.
//
// [PickClaim] selects the narrowest live claim covering a target. The final
// bearer uses [ClaimChain.AuthorizationHeader] to request one CID. A provider
// decodes the header's base64url payload and calls [VerifyPresentation] with
// the requested CID, the stored labels and the provider's network.
//
// # Security
//
// By default [DeriveGroupKey] requests two signatures for a new key and
// one with a recorded commitment. [WithSignerDeterminismCheck] controls
// whether to repeat the request. The owner and any supplied commitment
// are always checked.
//
// See [Signer], [WithPassword], [GroupKey.NewPiece], [GroupKey.Destroy]
// and [PieceKey] for the caller's responsibilities.
//
// # Errors
//
// A value the package refuses is reported as an [*Error] with a stable
// [Code].
package keysmith
