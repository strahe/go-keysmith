package keysmith

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"slices"
	"strings"
	"testing"
)

const (
	vectorsFile       = "testdata/vectors.json"
	vectorsSHA256     = "8078b1215f0737f6b0a78f6029e377db31f5504a3df2d12ad875948c656a4a5a"
	claimsVectorsFile = "testdata/claims-vectors.json"
	claimsVectorsHash = "c202f10236488b44fb8aad82a632b9bed39ec3df577bce35a54e58e5c115b8d9"
)

// vectorKeys lists every top-level key of vectors.json. recipient, grant and
// pieceGrant cover grants, which this package does not implement.
var vectorKeys = []string{
	"description", "owner", "groupKeyId", "groupKey", "passwordGroupKey", "group", "piece",
	"dataSet", "format1DataSet", "recipient", "grant", "pieceGrant", "refused",
}

func readVectorFile(t *testing.T, path, wantSHA256 string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(data)
	if got := hex.EncodeToString(sum[:]); got != wantSHA256 {
		t.Fatalf("%s: sha256 %s, want %s", path, got, wantSHA256)
	}
	return data
}

func loadVectors(t *testing.T) map[string]json.RawMessage {
	t.Helper()
	var sections map[string]json.RawMessage
	if err := json.Unmarshal(readVectorFile(t, vectorsFile, vectorsSHA256), &sections); err != nil {
		t.Fatal(err)
	}
	for key := range sections {
		if !slices.Contains(vectorKeys, key) {
			t.Fatalf("%s: unknown key %q", vectorsFile, key)
		}
	}
	return sections
}

// vector decodes one top-level section of vectors.json into v.
func vector(t *testing.T, section string, v any) {
	t.Helper()
	if err := json.Unmarshal(loadVectors(t)[section], v); err != nil {
		t.Fatalf("%s: %s: %v", vectorsFile, section, err)
	}
}

func unhex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(strings.TrimPrefix(s, "0x"))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestVectorFilesAreUnmodified(t *testing.T) {
	loadVectors(t)
	readVectorFile(t, claimsVectorsFile, claimsVectorsHash)
}
