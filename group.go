package keysmith

import "strings"

const (
	maxGroupPathLength = 128
	maxGroupDepth      = 8
	maxGroupNameLength = 32
)

// GroupPath is a path of group names joined by "/", top group first, such as
// "admin/finance". The zero value means no group.
//
// A group name is 1 to 32 of a-z, 0-9, ".", "_" and "-", starting with a
// letter or digit. A path has at most 8 names and 128 bytes. Group paths are
// public: they are stored in piece labels.
type GroupPath struct {
	path string
}

// ParseGroupPath checks s against the rules of [GroupPath]. A path that breaks
// them is refused, never corrected.
func ParseGroupPath(s string) (GroupPath, error) {
	if len(s) > maxGroupPathLength {
		return GroupPath{}, refuse(CodeBadGroup, "a group path is at most 128 bytes")
	}
	names := strings.Split(s, "/")
	if len(names) > maxGroupDepth {
		return GroupPath{}, refuse(CodeBadGroup, "a group path has at most 8 names")
	}
	for _, name := range names {
		if !validGroupName(name) {
			return GroupPath{}, refuse(CodeBadGroup,
				`a group name is 1 to 32 of a-z, 0-9, ".", "_" and "-", starting with a letter or digit`)
		}
	}
	return GroupPath{path: s}, nil
}

// String returns the path as it was parsed, or "" for no group.
func (p GroupPath) String() string {
	return p.path
}

// MarshalText returns the same text as String.
func (p GroupPath) MarshalText() ([]byte, error) {
	return []byte(p.path), nil
}

// UnmarshalText parses text as [ParseGroupPath] does, and reads empty text as
// no group.
func (p *GroupPath) UnmarshalText(text []byte) error {
	if len(text) == 0 {
		*p = GroupPath{}
		return nil
	}
	return unmarshalText(p, text, ParseGroupPath)
}

// IsZero reports whether p means no group.
func (p GroupPath) IsZero() bool {
	return p.path == ""
}

func validGroupName(name string) bool {
	if name == "" || len(name) > maxGroupNameLength {
		return false
	}
	for i := range len(name) {
		c := name[i]
		switch {
		case c >= 'a' && c <= 'z', c >= '0' && c <= '9':
		case i > 0 && (c == '.' || c == '_' || c == '-'):
		default:
			return false
		}
	}
	return true
}
