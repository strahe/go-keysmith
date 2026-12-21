package keysmith

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"math"
	"reflect"
	"strings"
	"sync"
	"testing"
)

type pieceVector struct {
	Metadata map[string]any `json:"metadata"`
	Key      string         `json:"key"`
}

// ownerKey returns the vector wallet's group key.
func ownerKey(t *testing.T) *GroupKey {
	t.Helper()
	signer, ref := owner(t)
	key, err := DeriveGroupKey(t.Context(), signer, ref)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func mustGroup(t *testing.T, path string) GroupPath {
	t.Helper()
	group, err := ParseGroupPath(path)
	if err != nil {
		t.Fatal(err)
	}
	return group
}

func TestGroupNodeVector(t *testing.T) {
	var want struct {
		Path string `json:"path"`
		Key  string `json:"key"`
	}
	vector(t, "group", &want)
	key := ownerKey(t)

	path := mustGroup(t, want.Path)
	held, err := key.DeriveGroup(path)
	if err != nil {
		t.Fatal(err)
	}
	defer held.Destroy()
	if held.Descriptor() != NewDescriptor(key.Ref(), GroupNode(path)) || held.Descriptor().Holding() != GroupNode(path) {
		t.Fatal("unexpected holding")
	}
	node, err := held.KeyBytes()
	defer clear(node)
	if err != nil {
		t.Fatal(err)
	}
	if got := "0x" + hex.EncodeToString(node); got != want.Key {
		t.Fatalf("key of group %s is %s, want %s", want.Path, got, want.Key)
	}
}

func TestOpenPieceVector(t *testing.T) {
	var want pieceVector
	vector(t, "piece", &want)
	key := ownerKey(t)

	labels, err := ParsePieceLabels(want.Metadata)
	if err != nil {
		t.Fatal(err)
	}
	piece, err := key.OpenPiece(labels)
	if err != nil {
		t.Fatal(err)
	}
	if got := "0x" + hex.EncodeToString(piece); got != want.Key {
		t.Fatalf("piece key %s, want %s", got, want.Key)
	}

	written := maps.Clone(want.Metadata)
	written[labelVersion] = int64(2)
	if got := labels.AppMetadata(); !reflect.DeepEqual(got, written) {
		t.Fatalf("AppMetadata() = %#v, want %#v", got, written)
	}

	// Upstream has no vector for a piece outside any group. This key is
	// HKDF-SHA256 of the vector group key with the info
	// "foc/acl/piece/v2" + the vector salt, computed independently.
	const ungrouped = "0xf8ae2606fac21b1f39d3b9f55590ac7cbbe5e9b2fc05a8117472732bb00b97d5"
	labels.Group = GroupPath{}
	piece, err = key.OpenPiece(labels)
	if err != nil {
		t.Fatal(err)
	}
	if got := "0x" + hex.EncodeToString(piece); got != ungrouped {
		t.Fatalf("piece key without a group %s, want %s", got, ungrouped)
	}
}

func TestNewPieceCanBeOpenedFromItsLabels(t *testing.T) {
	key := ownerKey(t)
	for _, group := range []GroupPath{{}, mustGroup(t, "admin/finance")} {
		piece, labels, err := key.NewPiece(group)
		if err != nil {
			t.Fatal(err)
		}
		if len(piece) != keySize {
			t.Fatalf("piece key is %d bytes", len(piece))
		}
		metadata := labels.AppMetadata()
		if labels.Owner != key.Ref().Owner || metadata[labelOwner] != key.Ref().Owner.String() {
			t.Fatalf("a new piece is labelled with owner %v", metadata[labelOwner])
		}
		if labels.GroupKeyID != key.Ref().GroupKeyID || labels.Group != group {
			t.Fatalf("a new piece is labelled %+v", labels)
		}
		if _, hasGroup := metadata[labelGroup]; hasGroup == group.IsZero() {
			t.Fatalf("group %q: foc/group present is %t", group, hasGroup)
		}
		read, err := ParsePieceLabels(metadata)
		if err != nil {
			t.Fatal(err)
		}
		if read != labels {
			t.Fatalf("labels read back as %+v, want %+v", read, labels)
		}
		reopened, err := key.OpenPiece(read)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(reopened, piece) {
			t.Fatal("the reopened piece key differs")
		}

		again, others, err := key.NewPiece(group)
		if err != nil {
			t.Fatal(err)
		}
		if others.Salt == labels.Salt || bytes.Equal(again, piece) {
			t.Fatal("two new pieces share a salt or a key")
		}
	}
}

func TestOpenPieceChecksGroupKeyAndOwner(t *testing.T) {
	key := ownerKey(t)
	piece, labels, err := key.NewPiece(GroupPath{})
	if err != nil {
		t.Fatal(err)
	}

	otherKey := labels
	otherKey.GroupKeyID = NewGroupKeyID()
	_, err = key.OpenPiece(otherKey)
	assertRefused(t, err, CodeNotCovered)

	otherOwner := labels
	otherOwner.Owner[0] ^= 1
	_, err = key.OpenPiece(otherOwner)
	assertRefused(t, err, CodeNotCovered)

	ungated := labels
	ungated.Owner = Address{}
	if _, has := ungated.AppMetadata()[labelOwner]; has {
		t.Fatal("labels without an owner wrote foc/own")
	}
	reopened, err := key.OpenPiece(ungated)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(reopened, piece) {
		t.Fatal("the piece key depends on foc/own")
	}
}

func TestExplicitZeroOwner(t *testing.T) {
	var want pieceVector
	vector(t, "piece", &want)
	key := ownerKey(t)
	const zero = "0x0000000000000000000000000000000000000000"
	want.Metadata[labelOwner] = zero
	labels, err := ParsePieceLabels(want.Metadata)
	if err != nil {
		t.Fatal(err)
	}
	if !labels.HasOwner() || labels.Owner != (Address{}) || labels.AppMetadata()[labelOwner] != zero {
		t.Fatal("explicit zero owner lost")
	}
	encoded, err := json.Marshal(labels)
	if err != nil {
		t.Fatal(err)
	}
	var read PieceLabels
	if err := json.Unmarshal(encoded, &read); err != nil || read != labels {
		t.Fatalf("explicit zero owner changed during JSON round trip: %v", err)
	}

	_, err = key.OpenPiece(read)
	assertRefused(t, err, CodeNotCovered)
	recovered, err := key.OpenPieceWithLegacyZeroOwner(read)
	if err != nil || !bytes.Equal(recovered, unhex(t, want.Key)) {
		t.Fatalf("legacy recovery failed: %v", err)
	}
	other := read
	other.GroupKeyID[0] ^= 1
	_, err = key.OpenPieceWithLegacyZeroOwner(other)
	assertRefused(t, err, CodeNotCovered)
	other = read
	other.Owner[0] = 1
	_, err = key.OpenPieceWithLegacyZeroOwner(other)
	assertRefused(t, err, CodeNotCovered)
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

func TestVectorRefusals(t *testing.T) {
	var refused []struct {
		What       string         `json:"what"`
		Metadata   map[string]any `json:"metadata"`
		Commitment string         `json:"commitment"`
		CBOR       string         `json:"cbor"`
	}
	vector(t, "refused", &refused)
	want := map[string]Code{
		"A grant from keysmith 0.1.0 (v 1)":                         CodeFormat1,
		"A grant whose v is the float 2.0, not the integer 2":       CodeMalformed,
		"A grant whose map keys are not in the deterministic order": CodeMalformed,
		"An envelope from keysmith 0.1.0 (foc/v 1)":                 CodeFormat1,
		"A group key commitment from keysmith 0.1.0 (v1.)":          CodeFormat1,
		"An envelope whose foc/salt is not 16 bytes":                CodeMalformed,
	}
	seen := 0
	for _, r := range refused {
		code, ok := want[r.What]
		if !ok {
			t.Fatalf("unknown rejection case %q", r.What)
		}
		seen++
		var err error
		switch {
		case r.CBOR != "":
			_, err = ParseGrant(unhex(t, r.CBOR))
		case r.Commitment != "":
			_, err = ParseCommitment(r.Commitment)
		default:
			_, err = ParsePieceLabels(r.Metadata)
		}
		assertRefused(t, err, code)
	}
	if seen != len(want) {
		t.Fatalf("found %d of %d refusals in %s", seen, len(want), vectorsFile)
	}
}

// TestClaimsVectorLabels runs the label cases of claims-vectors.json. Those
// labels are read by a claim verifier, which also accepts an absent "foc/v"
// and the string "2"; this package reads envelope labels, so the version is
// filled in where absent and the string case is left out.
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

func TestKeysAreNotPrinted(t *testing.T) {
	const redactedGroupKey = "GroupKey(redacted)"
	key := ownerKey(t)
	piece, _, err := key.NewPiece(GroupPath{})
	if err != nil {
		t.Fatal(err)
	}
	holder := struct {
		Group *GroupKey
		Piece PieceKey
	}{key, piece}
	// A copy of the struct itself, made without the assignment go vet rejects.
	byValue := reflect.ValueOf(key).Elem().Interface()

	secrets := []string{
		hex.EncodeToString(key.secret.key[:]),
		hex.EncodeToString(piece),
		string(key.secret.key[:]),
		string(piece),
		fmt.Sprintf("%d", key.secret.key[:]),
		fmt.Sprintf("%d", []byte(piece)),
	}
	for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%X", "%d"} {
		if got := fmt.Sprintf(verb, key); got != redactedGroupKey {
			t.Fatalf("%s of a group key prints %q", verb, got)
		}
		if got := fmt.Sprintf(verb, piece); got != redactedPieceKey {
			t.Fatalf("%s of a piece key prints %q", verb, got)
		}
		for _, printed := range []string{fmt.Sprintf(verb, holder), fmt.Sprintf(verb, byValue)} {
			for _, secret := range secrets {
				if strings.Contains(printed, secret) || strings.Contains(strings.ToLower(printed), secret) {
					t.Fatalf("%s prints key material: %q", verb, printed)
				}
			}
		}
	}

	encoded, err := json.Marshal(map[string]any{"holder": holder, "keys": []PieceKey{piece}})
	if err != nil {
		t.Fatal(err)
	}
	outputs := map[string]string{"encoding/json": string(encoded)}
	for name, handler := range map[string]func(*bytes.Buffer) slog.Handler{
		"slog text": func(b *bytes.Buffer) slog.Handler { return slog.NewTextHandler(b, nil) },
		"slog json": func(b *bytes.Buffer) slog.Handler { return slog.NewJSONHandler(b, nil) },
	} {
		var out bytes.Buffer
		slog.New(handler(&out)).Info("piece", "key", piece, "group", key, "holder", holder)
		outputs[name] = out.String()
	}
	secrets = append(secrets,
		base64.StdEncoding.EncodeToString(key.secret.key[:]),
		base64.StdEncoding.EncodeToString(piece))
	for name, output := range outputs {
		if !strings.Contains(output, redactedPieceKey) {
			t.Fatalf("%s writes %q", name, output)
		}
		for _, secret := range secrets {
			if strings.Contains(output, secret) {
				t.Fatalf("%s writes key material: %q", name, output)
			}
		}
	}
	var decoded PieceKey
	if err := json.Unmarshal([]byte(`"`+redactedPieceKey+`"`), &decoded); err == nil {
		t.Fatalf("the placeholder decoded into a key: %x", []byte(decoded))
	}
}

func TestDestroyedAndZeroGroupKeys(t *testing.T) {
	derived := ownerKey(t)
	ref, commitment, metadata := derived.Ref(), derived.Commitment(), derived.DataSetMetadata()
	_, labels, err := derived.NewPiece(GroupPath{})
	if err != nil {
		t.Fatal(err)
	}
	// A second GroupKey value that shares the first one's secret, as a copy would.
	shared := &GroupKey{ref: derived.ref, commitment: derived.commitment, secret: derived.secret}
	held := derived.secret.key

	derived.Destroy()
	derived.Destroy()
	if *held != ([keySize]byte{}) {
		t.Fatal("Destroy left the key bytes in memory")
	}

	otherKey := labels
	otherKey.GroupKeyID = NewGroupKeyID()
	otherOwner := labels
	otherOwner.Owner[0] ^= 1
	cases := []struct {
		name   string
		key    *GroupKey
		labels PieceLabels
	}{
		{"destroyed", derived, labels},
		{"destroyed, labels of another group key", derived, otherKey},
		{"destroyed, labels of another owner", derived, otherOwner},
		{"sharing the destroyed secret", shared, labels},
		{"zero", new(GroupKey), labels},
	}
	for _, tc := range cases {
		if _, _, err := tc.key.NewPiece(GroupPath{}); !errors.Is(err, ErrKeyDestroyed) {
			t.Fatalf("%s: NewPiece returned %v", tc.name, err)
		}
		if _, err := tc.key.OpenPiece(tc.labels); !errors.Is(err, ErrKeyDestroyed) {
			t.Fatalf("%s: OpenPiece returned %v", tc.name, err)
		}
	}
	new(GroupKey).Destroy()
	var none *GroupKey
	none.Destroy()
	if derived.Ref() != ref || derived.Commitment() != commitment || !maps.Equal(derived.DataSetMetadata(), metadata) {
		t.Fatal("Destroy changed the public values of the key")
	}
}

// Under the race detector this also proves Destroy does not race with use.
func TestGroupKeyConcurrentUse(t *testing.T) {
	key := ownerKey(t)
	group := mustGroup(t, "admin/finance")
	const workers = 8
	var started, wg sync.WaitGroup
	started.Add(workers)
	for range workers {
		wg.Go(func() {
			// Destroy waits until every worker has derived once.
			derived := sync.OnceFunc(started.Done)
			defer derived()
			for range 200 {
				piece, labels, err := key.NewPiece(group)
				if errors.Is(err, ErrKeyDestroyed) {
					return
				}
				if err != nil {
					t.Error(err)
					return
				}
				reopened, err := key.OpenPiece(labels)
				if errors.Is(err, ErrKeyDestroyed) {
					return
				}
				if err != nil || !bytes.Equal(piece, reopened) {
					t.Errorf("reopened piece differs: %v", err)
					return
				}
				derived()
			}
		})
	}
	wg.Go(func() {
		started.Wait()
		key.Destroy()
	})
	wg.Wait()
	if _, _, err := key.NewPiece(group); !errors.Is(err, ErrKeyDestroyed) {
		t.Fatalf("NewPiece after Destroy returned %v", err)
	}
}
