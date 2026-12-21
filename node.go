package keysmith

import "strings"

// Node identifies a group key, a group path or a single piece by its salt.
// The zero value names the root group key.
type Node struct {
	group GroupPath
	salt  Salt
	piece bool
}

// GroupNode names the group at path, or the root for an empty path.
func GroupNode(path GroupPath) Node {
	return Node{group: path}
}

// PieceNode names the piece with the given salt.
func PieceNode(salt Salt) Node {
	return Node{salt: salt, piece: true}
}

// ParseNode parses "groupKey", "group:<path>" or "piece:<salt>".
// It accepts either case for the salt's hexadecimal digits and prefix.
func ParseNode(s string) (Node, error) {
	if s == "groupKey" {
		return Node{}, nil
	}
	if path, ok := strings.CutPrefix(s, "group:"); ok {
		group, err := ParseGroupPath(path)
		if err != nil {
			return Node{}, err
		}
		return GroupNode(group), nil
	}
	if value, ok := strings.CutPrefix(s, "piece:"); ok {
		salt, err := ParseSalt(value)
		if err != nil {
			return Node{}, err
		}
		return PieceNode(salt), nil
	}
	return Node{}, refuse(CodeMalformed, "unrecognized grant node")
}

// IsRoot reports whether n names the root group key.
func (n Node) IsRoot() bool {
	return n == (Node{})
}

// Group returns the group path and whether n names a group.
func (n Node) Group() (GroupPath, bool) {
	return n.group, !n.group.IsZero()
}

// Salt returns the salt and whether n names a single piece.
func (n Node) Salt() (Salt, bool) {
	return n.salt, n.piece
}

// Reaches reports whether n covers a piece within the same group key.
// A piece node checks only the salt, a group checks only the path, and the
// root reaches every piece. It does not check the owner or group key id.
func (n Node) Reaches(labels ClaimLabels) (bool, error) {
	if n.piece {
		salt, err := labels.salt()
		return err == nil && n.covers(GroupPath{}, &salt), err
	}
	if n.IsRoot() {
		return true, nil
	}
	group, err := labels.group()
	return err == nil && n.covers(group, nil), err
}

func (n Node) covers(group GroupPath, salt *Salt) bool {
	if n.piece {
		return salt != nil && n.salt == *salt
	}
	_, ok := relative(n.group, group)
	return ok
}

// String returns the canonical node text used in grants and claims.
func (n Node) String() string {
	if n.piece {
		return "piece:" + n.salt.String()
	}
	if !n.group.IsZero() {
		return "group:" + n.group.String()
	}
	return "groupKey"
}

// MarshalText returns the same text as String.
func (n Node) MarshalText() ([]byte, error) {
	return []byte(n.String()), nil
}

// UnmarshalText parses text as [ParseNode] does.
func (n *Node) UnmarshalText(text []byte) error {
	return unmarshalText(n, text, ParseNode)
}

// Descriptor binds a format 2 node to its owner and group key id.
type Descriptor struct {
	Ref  GroupKeyRef
	Node Node
}

// NewDescriptor identifies the node under ref.
func NewDescriptor(ref GroupKeyRef, node Node) Descriptor {
	return Descriptor{Ref: ref, Node: node}
}
