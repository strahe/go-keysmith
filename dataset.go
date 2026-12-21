package keysmith

// CommitmentKey names the group key commitment in data set metadata.
const CommitmentKey = "foc/kc"

// DataSetMetadata builds the entries for a new data set from the group key
// reference and the root commitment, including for a delegate.
func DataSetMetadata(ref GroupKeyRef, commitment Commitment) map[string]string {
	return map[string]string{
		labelGroupKey: ref.GroupKeyID.String(),
		CommitmentKey: commitment.String(),
	}
}

// DataSetMetadata returns the entries for a new data set under this key.
func (k *GroupKey) DataSetMetadata() map[string]string {
	return DataSetMetadata(k.ref, k.commitment)
}

// GroupKeyIDOf returns the group key id that a data set's metadata records
// under "foc/gkid". ok is false if it records none, which includes a data set
// written by keysmith 0.1.0.
func GroupKeyIDOf(dataSetMetadata map[string]string) (id GroupKeyID, ok bool, err error) {
	text, ok := dataSetMetadata[labelGroupKey]
	if !ok {
		return id, false, nil
	}
	id, err = ParseGroupKeyID(text)
	return id, err == nil, err
}

// CommitmentOf returns the group key commitment that a data set's metadata
// records under "foc/kc". ok is false if it records none. A commitment
// written by keysmith 0.1.0 is refused with [ErrFormat1].
func CommitmentOf(dataSetMetadata map[string]string) (c Commitment, ok bool, err error) {
	text, ok := dataSetMetadata[CommitmentKey]
	if !ok {
		return c, false, nil
	}
	c, err = ParseCommitment(text)
	return c, err == nil, err
}
