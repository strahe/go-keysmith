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
	claimsVectorsHash = "1179b15fbc8a75ca3d169a6913c8ec10ccb83b77d1880fa08ba6e19f2d208fdc"
)

// vectorKeys lists every top-level key of vectors.json.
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

func TestVectorRefusals(t *testing.T) {
	var refused []struct {
		What       string         `json:"what"`
		Metadata   map[string]any `json:"metadata"`
		Commitment string         `json:"commitment"`
		CBOR       string         `json:"cbor"`
	}
	vector(t, "refused", &refused)
	want := map[string]Code{
		"A grant from keysmith 0.1.0 (v 1)":                         CodeFormat1,
		"A grant whose v is the float 2.0, not the integer 2":       CodeMalformed,
		"A grant whose map keys are not in the deterministic order": CodeMalformed,
		"An envelope from keysmith 0.1.0 (foc/v 1)":                 CodeFormat1,
		"A group key commitment from keysmith 0.1.0 (v1.)":          CodeFormat1,
		"An envelope whose foc/salt is not 16 bytes":                CodeMalformed,
	}
	seen := 0
	for _, r := range refused {
		code, ok := want[r.What]
		if !ok {
			t.Fatalf("unknown rejection case %q", r.What)
		}
		seen++
		var err error
		switch {
		case r.CBOR != "":
			_, err = ParseGrant(unhex(t, r.CBOR))
		case r.Commitment != "":
			_, err = ParseCommitment(r.Commitment)
		default:
			_, err = ParsePieceLabels(r.Metadata)
		}
		assertRefused(t, err, code)
	}
	if seen != len(want) {
		t.Fatalf("found %d of %d refusals in %s", seen, len(want), vectorsFile)
	}
}
