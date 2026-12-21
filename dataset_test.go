package keysmith

import (
	"maps"
	"testing"
)

func TestDataSetMetadataVector(t *testing.T) {
	var want map[string]string
	vector(t, "dataSet", &want)
	key := ownerKey(t)

	if got := key.DataSetMetadata(); !maps.Equal(got, want) {
		t.Fatalf("DataSetMetadata() = %v, want %v", got, want)
	}
	id, ok, err := GroupKeyIDOf(want)
	if err != nil || !ok || id != key.Ref().GroupKeyID {
		t.Fatalf("GroupKeyIDOf = %s, %t, %v", id, ok, err)
	}
	commitment, ok, err := CommitmentOf(want)
	if err != nil || !ok || commitment != key.Commitment() {
		t.Fatalf("CommitmentOf = %s, %t, %v", commitment, ok, err)
	}
	if got := DataSetMetadata(key.Ref(), commitment); !maps.Equal(got, want) {
		t.Fatalf("data set metadata from reference and commitment = %v, want %v", got, want)
	}
}

func TestDataSetMetadataReaders(t *testing.T) {
	var format1 struct {
		DataSet map[string]string `json:"dataSet"`
	}
	vector(t, "format1DataSet", &format1)

	if _, ok, err := GroupKeyIDOf(format1.DataSet); ok || err != nil {
		t.Fatalf("a keysmith 0.1.0 data set: GroupKeyIDOf = %t, %v", ok, err)
	}
	_, _, err := CommitmentOf(format1.DataSet)
	assertRefused(t, err, CodeFormat1, "")

	for _, empty := range []map[string]string{nil, {}, {"bucket": "photos"}} {
		if _, ok, err := GroupKeyIDOf(empty); ok || err != nil {
			t.Fatalf("GroupKeyIDOf(%v) = %t, %v", empty, ok, err)
		}
		if _, ok, err := CommitmentOf(empty); ok || err != nil {
			t.Fatalf("CommitmentOf(%v) = %t, %v", empty, ok, err)
		}
	}

	id, ok, err := GroupKeyIDOf(map[string]string{labelGroupKey: "0x00ABCDEF0123456789ABCDEF01234567"})
	if err != nil || !ok || id.String() != "0x00abcdef0123456789abcdef01234567" {
		t.Fatalf("an uppercase foc/gkid: %s, %t, %v", id, ok, err)
	}
	_, ok, err = GroupKeyIDOf(map[string]string{labelGroupKey: "0xzz"})
	assertRefused(t, err, CodeMalformed, "0xzz")
	if ok {
		t.Fatal("a malformed foc/gkid reported as present")
	}
	_, ok, err = CommitmentOf(map[string]string{CommitmentKey: "v2.00"})
	assertRefused(t, err, CodeMalformed, "v2.00")
	if ok {
		t.Fatal("a malformed foc/kc reported as present")
	}

	_, _, err = GroupKeyIDOf(map[string]string{labelGroupKey: ""})
	assertRefused(t, err, CodeMalformed)
	_, _, err = CommitmentOf(map[string]string{CommitmentKey: ""})
	assertRefused(t, err, CodeMalformed)
}
