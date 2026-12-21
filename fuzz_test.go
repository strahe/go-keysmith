package keysmith

import "testing"

func FuzzParseGroupPath(f *testing.F) {
	for _, seed := range []string{"", "a", "admin/finance", "a/b/c/d/e/f/g/h/i", "Team", "caf\u00e9", "a//b", "x\xed\xa0\x80"} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, s string) {
		p, err := ParseGroupPath(s)
		if err != nil {
			return
		}
		if p.String() != s {
			t.Fatalf("ParseGroupPath(%q) = %q", s, p.String())
		}
	})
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
