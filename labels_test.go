package keysmith

import (
	"bytes"
	"encoding/json"
	"fmt"
	"maps"
	"math"
	"strings"
	"testing"
)

func TestNewPieceLabelsPreservesZeroOwner(t *testing.T) {
	ref := GroupKeyRef{GroupKeyID: NewGroupKeyID()}
	salt := NewSalt()
	labels := NewPieceLabels(ref, salt, GroupPath{})
	raw := labels.ClaimLabels()
	if !labels.HasOwner() || raw[labelOwner] != ref.Owner.String() || raw[labelSalt] != salt.String() {
		t.Fatal("new labels lost the zero owner or changed the supplied salt")
	}
	if got, err := raw.parse(true); err != nil || got != labels {
		t.Fatalf("claim labels failed to round trip: %v", err)
	}
	for _, empty := range []any{nil, "", false, 0} {
		raw[labelOwner] = empty
		if _, present, err := raw.owner(); err != nil || present {
			t.Fatalf("unexpected owner for %v: %v", empty, err)
		}
	}
}

func TestPieceLabelsJSON(t *testing.T) {
	key := ownerKey(t)
	piece, labels, err := key.NewPiece(mustGroup(t, "admin/finance"))
	if err != nil {
		t.Fatal(err)
	}
	stored, err := json.Marshal(struct{ Labels PieceLabels }{labels})
	if err != nil {
		t.Fatal(err)
	}
	var entries struct{ Labels map[string]any }
	if err := json.Unmarshal(stored, &entries); err != nil {
		t.Fatal(err)
	}
	if entries.Labels[labelGroup] != "admin/finance" || entries.Labels[labelSalt] != labels.Salt.String() {
		t.Fatalf("stored as %s", stored)
	}

	var read struct{ Labels PieceLabels }
	if err := json.Unmarshal(stored, &read); err != nil {
		t.Fatal(err)
	}
	if read.Labels != labels {
		t.Fatalf("labels read back as %+v, want %+v", read.Labels, labels)
	}
	reopened, err := key.OpenPiece(read.Labels)
	if err != nil || !bytes.Equal(reopened, piece) {
		t.Fatalf("the piece key after a JSON round trip differs: %v", err)
	}

	err = json.Unmarshal(bytes.Replace(stored, []byte("admin"), []byte("Admin"), 1), &read)
	assertRefused(t, err, CodeBadGroup)
	err = json.Unmarshal([]byte(`{"Labels":["foc/v",2]}`), &read)
	assertRefused(t, err, CodeMalformed)

	// An entry this package does not know is ignored, whatever its value.
	withExtra := bytes.Replace(stored, []byte(`{"foc/`), []byte(`{"app/n":1e400,"foc/`), 1)
	read.Labels = PieceLabels{}
	if err := json.Unmarshal(withExtra, &read); err != nil || read.Labels != labels {
		t.Fatalf("labels beside an unrelated entry read as %+v, %v", read.Labels, err)
	}
	if err := json.Unmarshal([]byte(`{"Labels":null}`), &read); err != nil || read.Labels != labels {
		t.Fatalf("a JSON null changed the labels: %+v, %v", read.Labels, err)
	}
}

func TestParsePieceLabelsAcceptsDecoderTypes(t *testing.T) {
	var want pieceVector
	vector(t, "piece", &want)
	expected, err := ParsePieceLabels(want.Metadata)
	if err != nil {
		t.Fatal(err)
	}

	anyKeys := func(version any) map[any]any {
		m := map[any]any{}
		for k, v := range want.Metadata {
			m[k] = v
		}
		m[labelVersion] = version
		return m
	}
	stringKeys := func(version any) map[string]any {
		m := maps.Clone(want.Metadata)
		m[labelVersion] = version
		return m
	}
	sources := map[string]any{
		"map[any]any, int64":          anyKeys(int64(2)),
		"map[any]any, uint64":         anyKeys(uint64(2)),
		"map[string]any, uint64":      stringKeys(uint64(2)),
		"map[string]any, float64":     stringKeys(float64(2)),
		"map[string]any, int":         stringKeys(2),
		"map[string]any, json.Number": stringKeys(json.Number("2")),
	}
	for name, source := range sources {
		got, err := ParsePieceLabels(source)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if got != expected {
			t.Fatalf("%s: read %+v, want %+v", name, got, expected)
		}
	}
}

func TestParsePieceLabelsTable(t *testing.T) {
	const (
		id     = "0x00112233445566778899aabbccddeeff"
		salt   = "0x000102030405060708090a0b0c0d0e0f"
		mixed  = "0xF39fd6e51aad88f6f4ce6ab8827279cfffb92266"
		absent = "<absent>"
	)
	base := func(changes map[string]any) map[string]any {
		m := map[string]any{labelVersion: int64(2), labelGroupKey: id, labelSalt: salt}
		for k, v := range changes {
			if v == absent {
				delete(m, k)
				continue
			}
			m[k] = v
		}
		return m
	}
	var nilNumber *json.Number

	refused := []struct {
		name     string
		metadata any
		code     Code
	}{
		{"nil", nil, CodeMalformed},
		{"nil map", map[string]any(nil), CodeMalformed},
		{"not a map", []any{"foc/v", 2}, CodeMalformed},
		{"foc/ks without foc/gkid", base(map[string]any{format1GroupKey: id, labelGroupKey: absent}), CodeFormat1},
		{"nil foc/ks without foc/gkid", base(map[string]any{format1GroupKey: nil, labelGroupKey: absent}), CodeFormat1},
		{"foc/ks with a nil foc/gkid", base(map[string]any{format1GroupKey: id, labelGroupKey: nil}), CodeMalformed},
		{"foc/v 1", base(map[string]any{labelVersion: int64(1)}), CodeFormat1},
		{"foc/v 1.0", base(map[string]any{labelVersion: float64(1)}), CodeFormat1},
		{`foc/v "1"`, base(map[string]any{labelVersion: "1"}), CodeFormat1},
		{`foc/v "2"`, base(map[string]any{labelVersion: "2"}), CodeMalformed},
		{"foc/v 3", base(map[string]any{labelVersion: int64(3)}), CodeMalformed},
		{"foc/v 2.5", base(map[string]any{labelVersion: 2.5}), CodeMalformed},
		{"foc/v true", base(map[string]any{labelVersion: true}), CodeMalformed},
		{"foc/v nil", base(map[string]any{labelVersion: nil}), CodeMalformed},
		{"foc/v a nil number", base(map[string]any{labelVersion: nilNumber}), CodeMalformed},
		{"foc/v absent", base(map[string]any{labelVersion: absent}), CodeMalformed},
		{"foc/gkid absent", base(map[string]any{labelGroupKey: absent}), CodeMalformed},
		{"foc/gkid nil", base(map[string]any{labelGroupKey: nil}), CodeMalformed},
		{"foc/gkid not a string", base(map[string]any{labelGroupKey: int64(7)}), CodeMalformed},
		{"foc/gkid too short", base(map[string]any{labelGroupKey: "0x2a"}), CodeMalformed},
		{"foc/group empty", base(map[string]any{labelGroup: ""}), CodeBadGroup},
		{"foc/group uppercase", base(map[string]any{labelGroup: "Team"}), CodeBadGroup},
		{"foc/group not a string", base(map[string]any{labelGroup: int64(7)}), CodeMalformed},
		{"foc/own not an address", base(map[string]any{labelOwner: "0x1234"}), CodeMalformed},
		{"foc/own not hex", base(map[string]any{labelOwner: "0x" + strings.Repeat("zz", 20)}), CodeMalformed},
		{"foc/own with a 0X prefix", base(map[string]any{labelOwner: "0X" + mixed[2:]}), CodeMalformed},
		{"foc/own a number", base(map[string]any{labelOwner: uint64(7)}), CodeMalformed},
		{"foc/own bytes", base(map[string]any{labelOwner: make([]byte, 20)}), CodeMalformed},
		{"foc/own a list", base(map[string]any{labelOwner: []any{}}), CodeMalformed},
		{"foc/own true", base(map[string]any{labelOwner: true}), CodeMalformed},
		{"foc/salt absent", base(map[string]any{labelSalt: absent}), CodeMalformed},
		{"foc/salt nil", base(map[string]any{labelSalt: nil}), CodeMalformed},
		{"foc/salt not a string", base(map[string]any{labelSalt: int64(7)}), CodeMalformed},
		{"foc/salt one byte", base(map[string]any{labelSalt: "0xab"}), CodeMalformed},
		{"version before id", base(map[string]any{labelVersion: int64(1), labelGroupKey: "0x2a"}), CodeFormat1},
		{"id before group", base(map[string]any{labelGroupKey: "0x2a", labelGroup: "Team"}), CodeMalformed},
		{"group before owner", base(map[string]any{labelGroup: "Team", labelOwner: "0x1234"}), CodeBadGroup},
		{"group before salt", base(map[string]any{labelGroup: "Team", labelSalt: "0xab"}), CodeBadGroup},
	}
	for _, tc := range refused {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ParsePieceLabels(tc.metadata)
			assertRefused(t, err, tc.code)
		})
	}

	noOwner := map[string]any{
		"absent": absent, "nil": nil, "empty": "", "false": false,
		"zero": int64(0), "unsigned zero": uint64(0), "zero float": float64(0), "NaN": math.NaN(),
		"zero json.Number": json.Number("0"),
	}
	for name, value := range noOwner {
		labels, err := ParsePieceLabels(base(map[string]any{labelOwner: value}))
		if err != nil {
			t.Fatalf("foc/own %s: %v", name, err)
		}
		if labels.HasOwner() {
			t.Fatalf("foc/own %s read as an owner", name)
		}
	}

	labels, err := ParsePieceLabels(base(map[string]any{
		labelOwner: mixed, labelGroup: nil, format1GroupKey: id, "app/extra": "ignored",
	}))
	if err != nil {
		t.Fatal(err)
	}
	if got := labels.Owner.String(); got != strings.ToLower(mixed) {
		t.Fatalf("mixed-case foc/own read as %s", got)
	}
	if !labels.Group.IsZero() {
		t.Fatal("a nil foc/group read as a group")
	}
}

func TestParsePieceLabelsDoesNotEchoInput(t *testing.T) {
	const (
		text   = "0xdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef"
		number = int64(8675309424242)
	)
	for _, label := range []string{labelVersion, labelGroupKey, labelGroup, labelOwner, labelSalt} {
		for _, value := range []any{text, number} {
			metadata := map[string]any{
				labelVersion:  int64(2),
				labelGroupKey: "0x00112233445566778899aabbccddeeff",
				labelSalt:     "0x000102030405060708090a0b0c0d0e0f",
			}
			metadata[label] = value
			_, err := ParsePieceLabels(metadata)
			if err == nil {
				t.Fatalf("%s set to %v: accepted", label, value)
			}
			if strings.Contains(err.Error(), fmt.Sprint(value)) {
				t.Fatalf("%s: message %q repeats the refused value", label, err)
			}
		}
	}
}

func TestClaimLabelVersion(t *testing.T) {
	labels := NewPieceLabels(GroupKeyRef{Owner: Address{1}}, NewSalt(), mustGroup(t, "team"))
	raw := labels.ClaimLabels()
	for _, version := range []any{"2", nil} {
		if version == nil {
			delete(raw, labelVersion)
		} else {
			raw[labelVersion] = version
		}
		got, err := raw.parse(true)
		if err != nil || got != labels {
			t.Fatalf("claim version %v: %v", version, err)
		}
		_, err = ParsePieceLabels(raw)
		assertRefused(t, err, CodeMalformed)
	}
	for _, version := range []any{1, "1", 3, "3", nil} {
		raw[labelVersion] = version
		want := CodeMalformed
		if version == 1 || version == "1" {
			want = CodeFormat1
		}
		_, err := raw.parse(true)
		assertRefused(t, err, want)
	}
	_, err := (ClaimLabels{format1GroupKey: "legacy"}).id()
	assertRefused(t, err, CodeFormat1)
}

func TestClaimLabelChecksReadOnlyRequiredFields(t *testing.T) {
	id := NewGroupKeyID()
	raw := ClaimLabels{labelGroupKey: id.String(), labelGroup: "Bad", labelSalt: "0x01"}
	if _, present, err := raw.owner(); err != nil || present {
		t.Fatalf("expected an absent owner: %v", err)
	}
	if got, err := raw.id(); err != nil || got != id {
		t.Fatalf("reading the group key id failed: %v", err)
	}
	_, err := raw.salt()
	assertRefused(t, err, CodeMalformed)
	_, err = raw.parse(true)
	assertRefused(t, err, CodeBadGroup)
}

// TestClaimsVectorLabels checks the claim fixtures with ParsePieceLabels.
// Envelope labels require a numeric version, so supply it when absent
// and skip the string version.
func TestClaimsVectorLabels(t *testing.T) {
	var file struct {
		Cases []struct {
			Name   string         `json:"name"`
			Labels map[string]any `json:"labels"`
			Expect struct {
				Result string `json:"result"`
				Code   Code   `json:"code"`
			} `json:"expect"`
		} `json:"cases"`
	}
	if err := json.Unmarshal(readVectorFile(t, claimsVectorsFile, claimsVectorsHash), &file); err != nil {
		t.Fatal(err)
	}
	const (
		stringVersion = `Labels: foc/v as the string "2" is accepted`
		ungated       = "A piece with no foc/own is not gated: served without checking the group"
	)
	ran := 0
	for _, c := range file.Cases {
		if c.Name == stringVersion || !strings.HasPrefix(c.Name, "Labels") && c.Name != ungated {
			continue
		}
		ran++
		t.Run(c.Name, func(t *testing.T) {
			labels := maps.Clone(c.Labels)
			_, hasVersion := labels[labelVersion]
			_, format1 := labels[format1GroupKey]
			if !hasVersion && !format1 {
				labels[labelVersion] = int64(2)
			}
			_, err := ParsePieceLabels(labels)
			if c.Expect.Result == "served" {
				if err != nil {
					t.Fatal(err)
				}
				return
			}
			assertRefused(t, err, c.Expect.Code)
		})
	}
	if ran != 20 {
		t.Fatalf("ran %d label cases, want 20", ran)
	}
}

func FuzzParsePieceLabels(f *testing.F) {
	const (
		id    = "0x00112233445566778899aabbccddeeff"
		owner = "0xf39fd6e51aad88f6f4ce6ab8827279cfffb92266"
		salt  = "0x000102030405060708090a0b0c0d0e0f"
	)
	f.Add(int64(2), id, true, "admin/finance", true, owner, salt)
	f.Add(int64(2), id, false, "", true, (Address{}).String(), salt)
	f.Add(int64(1), "", true, "", true, "", "")
	f.Add(int64(2), "0X00112233445566778899AABBCCDDEEFF", false, "", false, "", "0x000102030405060708090A0B0C0D0E0F")
	f.Fuzz(func(t *testing.T, version int64, id string, hasGroup bool, group string, hasOwner bool, owner, salt string) {
		metadata := map[string]any{labelVersion: version, labelGroupKey: id, labelSalt: salt}
		if hasGroup {
			metadata[labelGroup] = group
		}
		if hasOwner {
			metadata[labelOwner] = owner
		}
		labels, err := ParsePieceLabels(metadata)
		if err != nil {
			return
		}
		if labels.HasOwner() != (hasOwner && owner != "") {
			t.Fatal("owner presence changed when parsing labels")
		}
		again, err := ParsePieceLabels(labels.AppMetadata())
		if err != nil {
			t.Fatalf("labels accepted once, then refused: %v", err)
		}
		if again != labels {
			t.Fatalf("labels read back as %+v, want %+v", again, labels)
		}
	})
}
