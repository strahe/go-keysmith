package keysmith

import (
	"bytes"
	"math"
	"reflect"
	"unicode/utf8"

	"github.com/fxamacker/cbor/v2"
)

// ByteStringKey represents a CBOR byte string used as a map key in Grant.Info.
// Use []byte for byte string values.
type ByteStringKey string

// MarshalCBOR encodes the key as bytes.
func (k ByteStringKey) MarshalCBOR() ([]byte, error) {
	return cbor.ByteString(k).MarshalCBOR()
}

const (
	maxCBORDepth = 64
	maxCBORItems = 128 * 1024
)

var (
	cborEnc, cborEncErr = cbor.CoreDetEncOptions().EncMode()
	cborDec, cborDecErr = cbor.DecOptions{
		DupMapKey:        cbor.DupMapKeyEnforcedAPF,
		IndefLength:      cbor.IndefLengthForbidden,
		TagsMd:           cbor.TagsForbidden,
		MapKeyByteString: cbor.MapKeyByteStringAllowed,
		UTF8:             cbor.UTF8RejectInvalid,
		MaxNestedLevels:  maxCBORDepth,
		MaxArrayElements: maxCBORItems,
		MaxMapPairs:      maxCBORItems,
	}.DecMode()
)

func encodeCBOR(v any) ([]byte, error) {
	data, _, err := canonicalCBOR(v)
	return data, err
}

func decodeCBOR(data []byte) (any, error) {
	var raw any
	if cborDecErr != nil || cborDec.Unmarshal(data, &raw) != nil {
		return nil, refuse(CodeMalformed, "invalid CBOR")
	}
	return checkCanonicalCBOR(data, raw)
}

func checkCanonicalCBOR(data []byte, raw any) (any, error) {
	encoded, v, err := canonicalCBOR(raw)
	if err != nil || !bytes.Equal(data, encoded) {
		return nil, refuse(CodeMalformed, "non-canonical CBOR")
	}
	return v, nil
}

func canonicalContainer(data []byte, v any) bool {
	if cborEncErr != nil {
		return false
	}
	b, err := cborEnc.Marshal(v)
	return err == nil && bytes.Equal(b, data)
}

func canonicalCBOR(raw any) ([]byte, any, error) {
	v, ok := cborValue(raw, 0)
	if !ok || cborEncErr != nil {
		return nil, nil, refuse(CodeMalformed, "unsupported CBOR value")
	}
	data, err := cborEnc.Marshal(v)
	if err != nil {
		return nil, nil, refuse(CodeMalformed, "cannot encode CBOR")
	}
	return data, v, nil
}

type checkedField []byte

func cborValue(v any, depth int) (any, bool) {
	switch v := v.(type) {
	case checkedField:
		return cbor.RawMessage(v), depth == 1
	case []byte:
		if v == nil {
			return []byte{}, true
		}
		return v, true
	case []any:
		if depth >= maxCBORDepth || len(v) > maxCBORItems {
			return nil, false
		}
		a := make([]any, len(v))
		for i, value := range v {
			item, ok := cborValue(value, depth+1)
			if !ok {
				return nil, false
			}
			a[i] = item
		}
		return a, true
	case map[any]any:
		return cborMap(v, depth)
	case map[string]any:
		return cborMap(v, depth)
	case map[uint64]any:
		return cborMap(v, depth)
	default:
		return cborScalar(v)
	}
}

func cborMap[K comparable](m map[K]any, depth int) (any, bool) {
	if depth >= maxCBORDepth || len(m) > maxCBORItems {
		return nil, false
	}
	out := make(map[any]any, len(m))
	hasNaN := false
	for k, v := range m {
		key, ok := cborScalar(k)
		if !ok {
			return nil, false
		}
		if n, isFloat := key.(float64); isFloat && math.IsNaN(n) {
			if hasNaN {
				return nil, false
			}
			hasNaN = true
		}
		if _, duplicate := out[key]; duplicate {
			return nil, false
		}
		value, ok := cborValue(v, depth+1)
		if !ok {
			return nil, false
		}
		out[key] = value
	}
	return out, true
}

// cborg writes any integral JavaScript Number in the safe range as an
// integer. Larger floating-point numbers keep their floating-point type.
func cborScalar(v any) (any, bool) {
	switch v := v.(type) {
	case nil, bool, ByteStringKey:
		return v, true
	case cbor.ByteString:
		return ByteStringKey(v), true
	case string:
		return v, utf8.ValidString(v)
	case uint, uint8, uint16, uint32, uint64:
		n := reflect.ValueOf(v).Uint()
		return n, n <= maxSafeInteger
	case int, int8, int16, int32, int64:
		n := reflect.ValueOf(v).Int()
		if n >= 0 {
			return uint64(n), n <= maxSafeInteger
		}
		return n, n >= -maxSafeInteger
	case float32, float64:
		n := reflect.ValueOf(v).Float()
		if math.Abs(n) <= maxSafeInteger && math.Trunc(n) == n {
			return cborScalar(int64(n))
		}
		return n, true
	default:
		return nil, false
	}
}
