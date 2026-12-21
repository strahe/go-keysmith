package keysmith

import (
	"strings"
	"testing"
)

func TestNodeText(t *testing.T) {
	group := mustGroup(t, "team/notes")
	salt := Salt{0xab, 0xcd}
	for _, tc := range []struct {
		node Node
		text string
	}{
		{Node{}, "groupKey"},
		{GroupNode(group), "group:team/notes"},
		{PieceNode(salt), "piece:0xabcd0000000000000000000000000000"},
		{PieceNode(Salt{}), "piece:0x00000000000000000000000000000000"},
	} {
		text, err := tc.node.MarshalText()
		if err != nil || string(text) != tc.text {
			t.Fatalf("MarshalText() = %q, %v, want %q", text, err, tc.text)
		}
		var node Node
		if err := node.UnmarshalText(text); err != nil || node != tc.node {
			t.Fatalf("UnmarshalText(%q) = %v, %v", tc.text, node, err)
		}
	}
	if !GroupNode(GroupPath{}).IsRoot() || PieceNode(Salt{}).IsRoot() {
		t.Fatal("the empty path names the root, the zero salt names a piece")
	}
	if path, ok := GroupNode(group).Group(); !ok || path != group {
		t.Fatal("group node lost its path")
	}
	if value, ok := PieceNode(Salt{}).Salt(); !ok || value != (Salt{}) {
		t.Fatal("zero salt was read as absent")
	}
}

func TestParseNode(t *testing.T) {
	node, err := ParseNode("piece:0XABCD0000000000000000000000000000")
	if err != nil || node.String() != "piece:0xabcd0000000000000000000000000000" {
		t.Fatalf("uppercase salt = %s, %v", node, err)
	}
	for _, input := range []string{"group:", "group:Team", "group:team/"} {
		assertRefused(t, node.UnmarshalText([]byte(input)), CodeBadGroup, input)
	}
	for _, input := range []string{"", "groupkey", "root", "piece:", "piece:0x01", "piece:0xzz"} {
		assertRefused(t, node.UnmarshalText([]byte(input)), CodeMalformed, input)
	}
	if node != PieceNode(Salt{0xab, 0xcd}) {
		t.Fatal("invalid text changed the node")
	}
}

func TestNodeReaches(t *testing.T) {
	salt := Salt{0xfa}
	group := GroupNode(mustGroup(t, "team/a"))
	piece := PieceNode(salt)
	for _, tc := range []struct {
		name   string
		node   Node
		labels ClaimLabels
		want   bool
		code   Code
	}{
		{"root", Node{}, ClaimLabels{labelGroup: "Bad", labelSalt: nil}, true, ""},
		{"exact group", group, ClaimLabels{labelGroup: "team/a"}, true, ""},
		{"child group", group, ClaimLabels{labelGroup: "team/a/notes", labelSalt: false}, true, ""},
		{"adjacent group", group, ClaimLabels{labelGroup: "team/ab"}, false, ""},
		{"outside group", group, nil, false, ""},
		{"bad path", group, ClaimLabels{labelGroup: "Bad"}, false, CodeBadGroup},
		{"piece", piece, ClaimLabels{labelSalt: strings.ToUpper(salt.String()), labelGroup: "Bad"}, true, ""},
		{"another piece", piece, ClaimLabels{labelSalt: (Salt{}).String()}, false, ""},
		{"missing salt", piece, nil, false, CodeMalformed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := tc.node.Reaches(tc.labels)
			if tc.code != "" {
				assertRefused(t, err, tc.code)
			} else if err != nil || got != tc.want {
				t.Fatalf("Reaches = %t, %v, want %t", got, err, tc.want)
			}
		})
	}
}
