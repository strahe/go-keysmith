package keysmith

const metadataCommitment = "foc/kc"

// DataSetMetadata returns the two entries to record in the metadata of a data
// set that holds this group key's pieces: its id under "foc/gkid" and its
// commitment under "foc/kc". Record them when the data set is created.
func (k *GroupKey) DataSetMetadata() map[string]string {
	return map[string]string{
		labelGroupKey:      k.ref.GroupKeyID.String(),
		metadataCommitment: k.commitment.String(),
	}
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
	text, ok := dataSetMetadata[metadataCommitment]
	if !ok {
		return c, false, nil
	}
	c, err = ParseCommitment(text)
	return c, err == nil, err
}
