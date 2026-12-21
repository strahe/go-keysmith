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
	"reflect"
	"strings"
	"sync"
	"testing"
)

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

func TestHeldGroup(t *testing.T) {
	root := ownerKey(t)
	path := mustGroup(t, "team/a")
	held, err := root.DeriveGroup(path)
	if err != nil {
		t.Fatal(err)
	}
	defer held.Destroy()
	for _, target := range []GroupPath{{}, path, mustGroup(t, "team/a/docs")} {
		key, labels, err := held.NewPiece(target)
		if err != nil {
			t.Fatal(err)
		}
		wantGroup := target
		if target.IsZero() {
			wantGroup = path
		}
		if labels.Group != wantGroup {
			t.Fatal("incorrect group on new piece")
		}
		child, err := held.WriteTarget(target)
		if err != nil {
			t.Fatal(err)
		}
		for _, opener := range []*HeldKey{root.Holding(), held, child} {
			got, err := opener.Resolver()(labels.AppMetadata())
			if err != nil || !bytes.Equal(got, key) {
				t.Fatalf("resolve: %v", err)
			}
		}
		child.Destroy()
	}
	for _, other := range []string{"team", "team/ab", "archive"} {
		target := mustGroup(t, other)
		_, labels, err := root.NewPiece(target)
		if err != nil {
			t.Fatal(err)
		}
		_, err = held.OpenPiece(labels)
		assertRefused(t, err, CodeNotCovered)
		_, err = held.WriteTarget(target)
		assertRefused(t, err, CodeNotCovered)
		_, _, err = held.NewPiece(target)
		assertRefused(t, err, CodeNotCovered)
	}
}

func TestHeldPiece(t *testing.T) {
	root := ownerKey(t)
	key, l, err := root.NewPiece(GroupPath{})
	if err != nil {
		t.Fatal(err)
	}
	h, err := NewHeldKey(Descriptor{Ref: root.Ref(), Node: PieceNode(l.Salt)}, key)
	if err != nil {
		t.Fatal(err)
	}
	want := bytes.Clone(key)
	clear(key)
	got, err := h.OpenPiece(l)
	if err != nil || !bytes.Equal(got, want) {
		t.Fatalf("read held piece: %v", err)
	}
	clear(got)
	_, _, err = h.NewPiece(GroupPath{})
	assertRefused(t, err, CodeNotCovered)
	_, err = h.WriteTarget(GroupPath{})
	assertRefused(t, err, CodeNotCovered)
	other := l
	other.Salt[0] ^= 1
	_, err = h.OpenPiece(other)
	assertRefused(t, err, CodePieceMismatch)
	l.Owner[0] ^= 1
	_, err = h.OpenPiece(l)
	assertRefused(t, err, CodeNotCovered)
	if fmt.Sprintf("%#v", *h) != "HeldKey(redacted)" {
		t.Fatal("unredacted holding")
	}
	raw, err := h.KeyBytes()
	if err != nil || !bytes.Equal(raw, want) {
		t.Fatal("underlying key changed")
	}
	h.Destroy()
	if _, err := h.KeyBytes(); !errors.Is(err, ErrKeyDestroyed) {
		t.Fatalf("after destroy: %v", err)
	}
}

func TestHoldingLifetime(t *testing.T) {
	root := ownerKey(t)
	view := root.Holding()
	independent, err := view.WriteTarget(GroupPath{})
	if err != nil {
		t.Fatal(err)
	}
	view.Destroy()
	if _, _, err := root.NewPiece(GroupPath{}); !errors.Is(err, ErrKeyDestroyed) {
		t.Fatalf("root after destroy: %v", err)
	}
	c, err := independent.Commitment()
	if err != nil || c != root.Commitment() {
		t.Fatal("independent child changed")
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
