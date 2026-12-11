// Package keysmith derives the encryption keys of Filecoin Onchain Cloud data
// from one wallet signature. It is a Go port of format 2 of @filoz/keysmith
// and derives the same keys.
//
// A wallet owns any number of group keys, each named by a [GroupKeyRef]. The
// wallet signs a fixed message for the group key and the signature is turned
// into the key, so the key is never stored: signing again gives the same key.
// Every piece of data then gets its own key, derived from the group key and a
// random salt. The salt travels with the piece in its labels, so the piece's
// key is derived again from the wallet and the piece.
//
// A [GroupPath] places a piece in a group below the group key, such as
// "admin/finance". Each group has its own key, derived from its parent's.
//
// The package only derives keys and builds their labels. Encrypting a piece,
// and storing the labels with it, is the job of a Filecoin Encryption
// Envelope (FEE) implementation.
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
// [WithCommitment]. Pass the app_metadata header of a piece's envelope to
// [ParsePieceLabels]; [GroupKey.OpenPiece] then returns the piece's key.
//
// # Security
//
// What the package requires of a caller is documented on [Signer],
// [WithPassword], [GroupKey.NewPiece], [GroupKey.Destroy] and [PieceKey].
//
// # Errors
//
// A value the package refuses is reported as an [*Error] with a stable
// [Code].
package keysmith
