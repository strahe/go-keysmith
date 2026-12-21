package interop_test

import (
	"errors"
	"maps"
	"testing"

	ks "github.com/strahe/go-keysmith"
)

func (s *suite) ownerRecovery(t *testing.T) {
	other := must(ks.DeriveGroupKey(t.Context(), s.owner, s.ref))
	copyMetadata := other.DataSetMetadata()
	other.Destroy()

	for _, flow := range []struct {
		name  string
		write func(*testing.T, ks.GroupPath, string) ([]byte, map[string]string)
		read  func(*testing.T, []byte, map[string]string, string) ownerResult
	}{
		{"Go-to-TypeScript", s.writeGo, s.readTypeScript},
		{"TypeScript-to-Go", s.writeTypeScript, s.readGo},
	} {
		check := func(t *testing.T, group ks.GroupPath, password string) {
			envelope, original := flow.write(t, group, password)
			labels := s.read(t, envelope)
			if labels.Group != group || labels.GroupKeyID == s.ref.GroupKeyID {
				t.Fatal("expected the requested group and a distinct group key for the copy")
			}
			if original[ks.CommitmentKey] == "" {
				t.Fatal("missing data set commitment")
			}
			open := func(t *testing.T, metadata map[string]string) {
				got := flow.read(t, envelope, metadata, password)
				defer clear(got.Key)
				if got.Code != "" {
					t.Fatalf("recovery failed: %s", got.Code)
				}
				s.open(t, got.Key, envelope, "shared data")
			}
			t.Run("original", func(t *testing.T) { open(t, original) })
			t.Run("copy", func(t *testing.T) { open(t, copyMetadata) })
			t.Run("wrong-commitment", func(t *testing.T) {
				wrong := maps.Clone(original)
				wrong[ks.CommitmentKey] = copyMetadata[ks.CommitmentKey]
				got := flow.read(t, envelope, wrong, password)
				defer clear(got.Key)
				if got.Code != ks.CodeCommitmentMismatch || got.Key != nil {
					t.Fatal("expected commitment mismatch and no key")
				}
			})
		}
		t.Run(flow.name+"/root", func(t *testing.T) { check(t, ks.GroupPath{}, "") })
		t.Run(flow.name+"/nested-password", func(t *testing.T) {
			check(t, must(ks.ParseGroupPath("admin/finance")), "cafe\u0301")
		})
	}
}

type ownerResult struct {
	Key  []byte
	Code ks.Code
}

func ownerOptions(password string) []ks.DeriveOption {
	if password == "" {
		return nil
	}
	return []ks.DeriveOption{ks.WithPassword([]byte(password))}
}

func (s *suite) writeGo(t *testing.T, group ks.GroupPath, password string) ([]byte, map[string]string) {
	ref := ks.GroupKeyRef{Owner: s.owner.Address, GroupKeyID: ks.NewGroupKeyID()}
	root := must(ks.DeriveGroupKey(t.Context(), s.owner, ref, ownerOptions(password)...))
	defer root.Destroy()
	key, labels, err := root.NewPiece(group)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(key)
	return s.seal(t, key, labels), root.DataSetMetadata()
}

func (s *suite) readGo(t *testing.T, envelope []byte, metadata map[string]string, password string) ownerResult {
	labels := s.read(t, envelope)
	ref := ks.GroupKeyRef{Owner: s.owner.Address, GroupKeyID: labels.GroupKeyID}
	opts := ownerOptions(password)
	id, ok, err := ks.GroupKeyIDOf(metadata)
	if err != nil || !ok {
		t.Fatal("missing or invalid data set group key id")
	}
	if id == ref.GroupKeyID {
		commitment, ok, err := ks.CommitmentOf(metadata)
		if err != nil || !ok {
			t.Fatal("missing or invalid data set commitment")
		}
		opts = append(opts, ks.WithCommitment(commitment))
	}
	root, err := ks.DeriveGroupKey(t.Context(), s.owner, ref, opts...)
	if err != nil {
		if root != nil {
			root.Destroy()
			t.Fatal("unexpected key on failed recovery")
		}
		if e, ok := errors.AsType[*ks.Error](err); ok {
			return ownerResult{Code: e.Code}
		}
		t.Fatal(err)
	}
	defer root.Destroy()
	return ownerResult{Key: must(root.OpenPiece(labels))}
}

func (s *suite) writeTypeScript(t *testing.T, group ks.GroupPath, password string) ([]byte, map[string]string) {
	var out struct {
		Key      []byte
		Labels   map[string]any
		Metadata map[string]string
	}
	s.call(t, "typescript", map[string]any{"op": "owner-write", "group": group, "password": password}, &out)
	defer clear(out.Key)
	return s.sealWithMetadata(t, out.Key, out.Labels), out.Metadata
}

func (s *suite) readTypeScript(t *testing.T, envelope []byte, metadata map[string]string, password string) ownerResult {
	var out ownerResult
	s.call(t, "typescript", map[string]any{
		"op": "owner-read", "labels": s.appMetadata(t, envelope), "metadata": metadata, "password": password,
	}, &out)
	return out
}
