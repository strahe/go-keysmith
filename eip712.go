package keysmith

import "golang.org/x/crypto/sha3"

var (
	domainSeparator = keccak256(
		keccak256([]byte("EIP712Domain(string name,string version)")),
		keccak256([]byte("Filecoin Encryption")),
		keccak256([]byte("2")),
	)
	groupKeyTypeHash = keccak256([]byte("GroupKey(address owner,bytes16 groupKeyId)"))
)

func keccak256(parts ...[]byte) []byte {
	h := sha3.NewLegacyKeccak256()
	for _, part := range parts {
		h.Write(part)
	}
	return h.Sum(nil)
}

// groupKeyDigest returns the EIP-712 hash of the GroupKey message that the
// owner's wallet signs to root the group key named by ref.
func groupKeyDigest(ref GroupKeyRef) []byte {
	var owner, id [32]byte
	copy(owner[12:], ref.Owner[:])
	copy(id[:], ref.GroupKeyID[:])
	structHash := keccak256(groupKeyTypeHash, owner[:], id[:])
	return keccak256([]byte{0x19, 0x01}, domainSeparator, structHash)
}
