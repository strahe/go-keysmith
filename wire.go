package keysmith

import "time"

const maxSafeInteger = 1<<53 - 1

func validateVersion(v any) error {
	switch v {
	case uint64(2):
		return nil
	case uint64(1), "1":
		return refuse(CodeFormat1, "format 1 is not supported")
	default:
		return refuse(CodeMalformed, "unsupported format version")
	}
}

func parseWireNode(s string) (Node, error) {
	node, err := ParseNode(s)
	if err != nil {
		return Node{}, err
	}
	if node.String() != s {
		return Node{}, refuse(CodeMalformed, "a node must be canonical")
	}
	return node, nil
}

func copyWireBytes(dst []byte, v any) bool {
	b, ok := v.([]byte)
	if !ok || len(b) != len(dst) {
		return false
	}
	copy(dst, b)
	return true
}

func wireSignature(v any) ([65]byte, error) {
	var sig [65]byte
	if !copyWireBytes(sig[:], v) {
		return [65]byte{}, refuse(CodeInvalidSignature, "a signature must be 65 bytes")
	}
	if err := validateWireSignature(sig); err != nil {
		return [65]byte{}, err
	}
	return sig, nil
}

func validateChainID(id uint64) error {
	if id > maxSafeInteger {
		return refuse(CodeMalformed, "chain id exceeds the format limit")
	}
	return nil
}

func unixSeconds(t time.Time) (int64, error) {
	s := t.Unix()
	if s < 0 || s > maxSafeInteger {
		return 0, refuse(CodeMalformed, "invalid Unix timestamp")
	}
	return s, nil
}

func wireSeconds(v any) (time.Time, error) {
	seconds, ok := v.(uint64)
	if !ok || seconds > maxSafeInteger {
		return time.Time{}, refuse(CodeMalformed, "invalid Unix timestamp")
	}
	return time.Unix(int64(seconds), 0).UTC(), nil
}
