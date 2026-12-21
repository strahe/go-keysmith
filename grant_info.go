package keysmith

import (
	"errors"

	"github.com/fxamacker/cbor/v2"
)

// RawGrantField holds the canonical CBOR of one [Grant.Info] value containing
// array or map keys. [Grant.MarshalBinary] validates the bytes before use.
type RawGrantField []byte

func addGrantInfo(fields map[any]any, info map[string]any) error {
	for name, value := range info {
		if raw, ok := value.(RawGrantField); ok {
			if !validGrantField(raw) {
				return refuse(CodeMalformed, "invalid grant extension")
			}
			value = checkedField(raw)
		}
		fields[name] = value
	}
	return nil
}

func readGrantInfo(fields map[any]any) (map[string]any, error) {
	var info map[string]any
	for key, value := range fields {
		if isFixedGrantField(key) {
			continue
		}
		name, ok := key.(string)
		if !ok {
			return nil, refuse(CodeMalformed, "unknown grant field")
		}
		if info == nil {
			info = make(map[string]any)
		}
		info[name] = value
	}
	return info, nil
}

func decodeGrantFields(data []byte) (map[any]any, error) {
	if cborDecErr != nil {
		return nil, refuse(CodeMalformed, "invalid CBOR")
	}
	var raw any
	if err := cborDec.Unmarshal(data, &raw); err != nil {
		if _, ok := errors.AsType[*cbor.InvalidMapKeyTypeError](err); ok {
			return decodeCompositeGrant(data)
		}
		return nil, refuse(CodeMalformed, "invalid CBOR")
	}
	value, err := checkCanonicalCBOR(data, raw)
	if err != nil {
		return nil, err
	}
	fields, ok := value.(map[any]any)
	if !ok {
		return nil, refuse(CodeMalformed, "a grant must be a CBOR map")
	}
	return fields, nil
}

// Decode fields separately to isolate composite keys in optional information.
func decodeCompositeGrant(data []byte) (map[any]any, error) {
	var fields map[any]cbor.RawMessage
	if cborDec.Unmarshal(data, &fields) != nil || fields == nil {
		return nil, refuse(CodeMalformed, "invalid grant map")
	}
	if !canonicalContainer(data, fields) {
		return nil, refuse(CodeMalformed, "non-canonical grant map")
	}
	out := make(map[any]any, len(fields))
	for key, raw := range fields {
		v, err := decodeCBOR(raw)
		if err != nil {
			if _, info := key.(string); !info || !validGrantField(raw) {
				return nil, err
			}
			v = RawGrantField(raw)
		}
		out[key] = v
	}
	return out, nil
}

// A comparable copy lets the decoder detect duplicate keys before a map
// is re-encoded in deterministic order. Both keys and values remain untrusted.
type encodedKey struct{ wire string }

func (k *encodedKey) UnmarshalCBOR(b []byte) error {
	k.wire = string(b)
	return nil
}

func (k encodedKey) MarshalCBOR() ([]byte, error) { return []byte(k.wire), nil }

func validGrantField(data []byte) bool {
	return validInfoItem(data, 1)
}

// Container round trips check key ordering and minimal length headers.
// RawMessage leaves the contents for recursive validation, including
// Keysmith's stricter rules for numbers and UTF-8.
func validInfoItem(data []byte, depth int) bool {
	if len(data) == 0 || cborDecErr != nil {
		return false
	}
	switch data[0] >> 5 {
	case 4:
		var items []cbor.RawMessage
		if depth >= maxCBORDepth || cborDec.Unmarshal(data, &items) != nil || !canonicalContainer(data, items) {
			return false
		}
		for _, v := range items {
			if !validInfoItem(v, depth+1) {
				return false
			}
		}
	case 5:
		var m map[encodedKey]cbor.RawMessage
		if depth >= maxCBORDepth || cborDec.Unmarshal(data, &m) != nil || !canonicalContainer(data, m) {
			return false
		}
		for k, v := range m {
			if !validInfoItem([]byte(k.wire), depth+1) || !validInfoItem(v, depth+1) {
				return false
			}
		}
	default:
		_, err := decodeCBOR(data)
		return err == nil
	}
	return true
}
