package keysmith

import (
	"maps"
	"reflect"
	"testing"
	"time"
)

func TestChainWireLocators(t *testing.T) {
	var vectors claimVectors
	readClaimVectors(t, &vectors)
	chain := vectors.example(t)
	chain.Expires = chain.Expires.UTC()
	chain.Links[1].PieceCID = []byte{}
	for _, payload := range []any{[]byte{1}, map[any]any{uint64(1): uint64(2)}} {
		data, err := encodeContainer(chain, payload)
		if err != nil {
			t.Fatal(err)
		}
		got, body, err := decodeContainer(data)
		if err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(got, chain) || !reflect.DeepEqual(body, payload) {
			t.Fatal("credential round trip lost a field or changed an absent or empty locator")
		}
	}
}

func TestChainWireFields(t *testing.T) {
	var vectors claimVectors
	readClaimVectors(t, &vectors)
	chain := vectors.example(t)
	wire, err := encodeContainer(chain, []byte{1})
	if err != nil {
		t.Fatal(err)
	}
	v, err := decodeCBOR(wire)
	if err != nil {
		t.Fatal(err)
	}
	items := v.([]any)
	links := items[1].([]any)
	root := links[0].(map[any]any)
	for _, tc := range []struct {
		index int
		field any
		value any
		code  Code
	}{
		{0, linkVersion, "1", CodeFormat1},
		{0, linkExpires, int64(-1), CodeMalformed},
		{0, linkGroupKeyCommitment, []byte{}, CodeMalformed},
		{1, linkVersion, uint64(1), CodeFormat1},
		{1, linkOwner, root[linkOwner], CodeMalformed},
		{1, linkGroupKeyID, root[linkGroupKeyID], CodeMalformed},
		{1, linkChainID, root[linkChainID], CodeMalformed},
		{1, linkGroupKeyCommitment, root[linkGroupKeyCommitment], CodeMalformed},
		{1, linkExpires, root[linkExpires], CodeMalformed},
		{1, linkPieceCID, nil, CodeMalformed},
		{1, linkPieceCID, "not bytes", CodeMalformed},
		{1, linkNode, "group:Invalid", CodeBadGroup},
		{1, linkSignature, make([]byte, 64), CodeInvalidSignature},
		{1, linkMaxDepth, uint64(256), CodeMalformed},
		{1, uint64(12), nil, CodeMalformed},
		{1, "field", nil, CodeMalformed},
	} {
		original := links[tc.index].(map[any]any)
		fields := maps.Clone(original)
		fields[tc.field] = tc.value
		links[tc.index] = fields
		data, err := encodeCBOR(items)
		links[tc.index] = original
		if err != nil {
			t.Fatal(err)
		}
		_, _, err = decodeContainer(data)
		assertClaimFailure(t, err, tc.code, tc.index)
	}
}

func TestChainWireEncodeBounds(t *testing.T) {
	var vectors claimVectors
	readClaimVectors(t, &vectors)
	chain := vectors.example(t)
	chain.Links[1].Signature[64] = 0
	_, err := encodeContainer(chain, nil)
	assertClaimFailure(t, err, CodeInvalidSignature, 1)
	chain.Links = chain.Links[:1]
	chain.Expires = time.Unix(maxSafeInteger+1, 0)
	_, err = encodeContainer(chain, nil)
	assertClaimFailure(t, err, CodeMalformed, 0)
	chain.ChainID = maxSafeInteger + 1
	chain.Expires = time.Unix(0, 0)
	_, err = encodeContainer(chain, nil)
	assertClaimFailure(t, err, CodeMalformed, 0)
}
