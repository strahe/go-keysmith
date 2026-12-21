package keysmith

import "strings"

const (
	// MaxGroupPathLength is the maximum path length in bytes, including slashes.
	MaxGroupPathLength = 128
	// MaxGroupDepth is the maximum number of names in a path.
	MaxGroupDepth = 8

	maxGroupNameLength = 32
)

// GroupPath is a path of group names joined by "/", top group first, such as
// "admin/finance". The zero value means no group.
//
// Group paths are public. Each name must satisfy [ValidateGroupName].
type GroupPath struct {
	path string
}

// ValidateGroupName accepts a single name of 1 to 32 characters from a-z,
// 0-9, ".", "_" and "-", starting with a letter or digit.
func ValidateGroupName(name string) error {
	if !validGroupName(name) {
		return refuse(CodeBadGroup,
			`a group name is 1 to 32 of a-z, 0-9, ".", "_" and "-", starting with a letter or digit`)
	}
	return nil
}

// ParseGroupPath checks s against the rules of [GroupPath]. A path that breaks
// them is refused, never corrected.
func ParseGroupPath(s string) (GroupPath, error) {
	if len(s) > MaxGroupPathLength {
		return GroupPath{}, refuse(CodeBadGroup, "a group path is at most 128 bytes")
	}
	names := strings.Split(s, "/")
	if len(names) > MaxGroupDepth {
		return GroupPath{}, refuse(CodeBadGroup, "a group path has at most 8 names")
	}
	for _, name := range names {
		if err := ValidateGroupName(name); err != nil {
			return GroupPath{}, err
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

// relative returns the path still to walk from parent to target.
func relative(parent, target GroupPath) (GroupPath, bool) {
	if parent.IsZero() {
		return target, true
	}
	if parent == target {
		return GroupPath{}, true
	}
	path, ok := strings.CutPrefix(target.path, parent.path+"/")
	if !ok {
		return GroupPath{}, false
	}
	return GroupPath{path: path}, true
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
