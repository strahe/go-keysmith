package keysmith

import (
	"strings"
	"testing"
)

func TestParseGroupPathAcceptsGroupNames(t *testing.T) {
	accepted := []string{
		"a",
		"0",
		"agent-memory",
		"v1.2_beta-3",
		"0x",
		"az09",
		"a.",
		"a-",
		strings.Repeat("a", 32),
		"super-secret/secret",
	}
	for _, path := range accepted {
		p, err := ParseGroupPath(path)
		if err != nil {
			t.Fatalf("ParseGroupPath(%q): %v", path, err)
		}
		if p.String() != path || p.IsZero() {
			t.Fatalf("ParseGroupPath(%q) = %q, zero %t", path, p.String(), p.IsZero())
		}
	}
}

func TestParseGroupName(t *testing.T) {
	for _, name := range []string{"v1.2_beta-3", strings.Repeat("0", 32)} {
		if got, err := ParseGroupName(name); err != nil || got != name {
			t.Fatalf("ParseGroupName(%q) = %q, %v", name, got, err)
		}
	}
	for _, name := range []string{"", "team/notes", "Team", ".hidden", strings.Repeat("a", 33)} {
		_, err := ParseGroupName(name)
		assertRefused(t, err, CodeBadGroup, name)
	}
}

func TestParseGroupPathRefusesOtherNames(t *testing.T) {
	refused := []string{
		"",
		"Team",
		"TEAM",
		"caf\u00e9",
		"cafe\u0301",
		"fin\u0430nce",
		"team\u200b",
		"\u202eteam",
		"key-\U0001F511",
		"x\xed\xa0\x80",
		".hidden",
		"-flag",
		"_private",
		"..",
		" team",
		"team ",
		"a b",
		"a:b",
		strings.Repeat("a", 33),
		"super-secret//secret",
		"/super-secret",
		"super-secret/",
		"super-secret/Secret",
	}
	for _, path := range refused {
		_, err := ParseGroupPath(path)
		assertRefused(t, err, CodeBadGroup, path)
	}
}

func TestParseGroupPathLimits(t *testing.T) {
	const eight = "a/b/c/d/e/f/g/h"
	longest := strings.Repeat("a", 32) + "/" + strings.Repeat("b", 32) + "/" + strings.Repeat("c", 32) + "/" + strings.Repeat("d", 29)
	if len(longest) != MaxGroupPathLength {
		t.Fatalf("test path is %d bytes, want %d", len(longest), MaxGroupPathLength)
	}
	for _, path := range []string{eight, longest} {
		if _, err := ParseGroupPath(path); err != nil {
			t.Fatalf("ParseGroupPath(%q): %v", path, err)
		}
	}
	for _, path := range []string{eight + "/i", longest + "d", strings.Repeat("a/", 10_000)} {
		_, err := ParseGroupPath(path)
		assertRefused(t, err, CodeBadGroup, path)
	}
}

func TestZeroGroupPathMeansNoGroup(t *testing.T) {
	var p GroupPath
	if !p.IsZero() || p.String() != "" {
		t.Fatalf("zero GroupPath = %q, zero %t", p.String(), p.IsZero())
	}
}
