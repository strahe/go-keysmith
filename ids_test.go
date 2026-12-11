package keysmith

import (
	"encoding"
	"encoding/json"
	"strings"
	"testing"
)

const (
	ownerChecksummed = "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266"
	ownerLowercase   = "0xf39fd6e51aad88f6f4ce6ab8827279cfffb92266"
)

func TestParseAddress(t *testing.T) {
	lower, err := ParseAddress(ownerLowercase)
	if err != nil {
		t.Fatal(err)
	}
	checksummed, err := ParseAddress(ownerChecksummed)
	if err != nil {
		t.Fatal(err)
	}
	if lower != checksummed {
		t.Fatal("the lowercase and checksummed spellings parse to different addresses")
	}
	if got := lower.String(); got != ownerLowercase {
		t.Fatalf("String() = %s, want %s", got, ownerLowercase)
	}
	accepted := []string{
		"0x1111111111111111111111111111111111111111",
		// The checksummed addresses of the EIP-55 specification.
		"0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed",
		"0xfB6916095ca1df60bB79Ce92cE3Ea74c37c5d359",
		"0xdbF03B407c01E7cD3CBea99509d93f8DDDC8C6FB",
		"0xD1220A0cf47c7B9Be7A2E6BA89F429762e7b9aDb",
	}
	for _, input := range accepted {
		if _, err := ParseAddress(input); err != nil {
			t.Fatalf("ParseAddress(%q): %v", input, err)
		}
	}

	flipped := "0x" + strings.Map(func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'f':
			return r - 'a' + 'A'
		case r >= 'A' && r <= 'F':
			return r - 'A' + 'a'
		}
		return r
	}, ownerChecksummed[2:])
	refused := map[string]string{
		"wrong checksum": flipped,
		"all uppercase":  "0x" + strings.ToUpper(ownerLowercase[2:]),
		"0X prefix":      "0X" + ownerLowercase[2:],
		"no prefix":      ownerLowercase[2:],
		"too short":      ownerLowercase[:40],
		"too long":       ownerLowercase + "00",
		"not hex":        "0x" + strings.Repeat("zz", 20),
		"leading space":  " " + ownerLowercase,
		"trailing line":  ownerLowercase + "\n",
		"empty":          "",
	}
	for name, input := range refused {
		t.Run(name, func(t *testing.T) {
			_, err := ParseAddress(input)
			assertRefused(t, err, CodeMalformed, input)
		})
	}
}

func TestParseGroupKeyIDAndSalt(t *testing.T) {
	const lower = "0x00abcdef0123456789abcdef01234567"
	for _, input := range []string{lower, "0x00ABCDEF0123456789ABCDEF01234567", "0X00abcdef0123456789abcdef01234567"} {
		id, err := ParseGroupKeyID(input)
		if err != nil {
			t.Fatalf("ParseGroupKeyID(%q): %v", input, err)
		}
		if got := id.String(); got != lower {
			t.Fatalf("GroupKeyID.String() = %s, want %s", got, lower)
		}
		salt, err := ParseSalt(input)
		if err != nil {
			t.Fatalf("ParseSalt(%q): %v", input, err)
		}
		if got := salt.String(); got != lower {
			t.Fatalf("Salt.String() = %s, want %s", got, lower)
		}
	}
	refused := []string{"", "0x", "0x2a", "0xzz", lower[2:], lower + "00", "0x" + strings.Repeat("zz", 16), " " + lower, lower + "\n"}
	for _, input := range refused {
		_, err := ParseGroupKeyID(input)
		assertRefused(t, err, CodeMalformed, input)
		_, err = ParseSalt(input)
		assertRefused(t, err, CodeMalformed, input)
	}
}

func TestNewGroupKeyIDIsRandom(t *testing.T) {
	first, second := NewGroupKeyID(), NewGroupKeyID()
	if first == second {
		t.Fatal("two new group key ids are equal")
	}
}

func TestParseCommitment(t *testing.T) {
	const valid = "v2.577089220f63dc662b4fc4a60abe1b48"
	c, err := ParseCommitment(valid)
	if err != nil {
		t.Fatal(err)
	}
	if got := c.String(); got != valid {
		t.Fatalf("String() = %s, want %s", got, valid)
	}

	malformed := []string{
		"",
		"v2.00",
		"v2.0123",
		"v2.577089220F63DC662B4FC4A60ABE1B48",
		"v3.0123456789abcdef0123456789abcdef",
		"v2.0.0123456789abcdef0123456789abcdef",
		"v2." + strings.Repeat("zz", 16),
		"v10.577089220f63dc662b4fc4a60abe1b48",
		"577089220f63dc662b4fc4a60abe1b48",
		" " + valid,
		valid + "\n",
	}
	for _, input := range malformed {
		_, err := ParseCommitment(input)
		assertRefused(t, err, CodeMalformed, input)
	}
	for _, input := range []string{"v1.577089220f63dc662b4fc4a60abe1b48", "v1.0123"} {
		_, err := ParseCommitment(input)
		assertRefused(t, err, CodeFormat1, input)
	}
}

func TestTextEncoding(t *testing.T) {
	const (
		id         = "0x00abcdef0123456789abcdef01234567"
		commitment = "v2.577089220f63dc662b4fc4a60abe1b48"
	)
	type record struct {
		Ref        GroupKeyRef
		Group      GroupPath
		Ungrouped  GroupPath
		Salt       Salt
		Commitment Commitment
	}
	encoded := `{"Ref":{"Owner":"` + ownerLowercase + `","GroupKeyID":"` + id + `"},` +
		`"Group":"admin/finance","Ungrouped":"","Salt":"` + id + `","Commitment":"` + commitment + `"}`
	var decoded record
	if err := json.Unmarshal([]byte(encoded), &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded.Ref.Owner.String() != ownerLowercase || decoded.Ref.GroupKeyID.String() != id ||
		decoded.Group.String() != "admin/finance" || !decoded.Ungrouped.IsZero() ||
		decoded.Salt.String() != id || decoded.Commitment.String() != commitment {
		t.Fatalf("decoded %+v", decoded)
	}
	again, err := json.Marshal(decoded)
	if err != nil {
		t.Fatal(err)
	}
	if string(again) != encoded {
		t.Fatalf("encoded %s, want %s", again, encoded)
	}

	owner := decoded.Ref.Owner
	refused := map[string]struct {
		into encoding.TextUnmarshaler
		text string
		code Code
	}{
		"address":      {&owner, "0X" + ownerLowercase[2:], CodeMalformed},
		"group key id": {new(GroupKeyID), "0x2a", CodeMalformed},
		"salt":         {new(Salt), "0x2a", CodeMalformed},
		"commitment":   {new(Commitment), "v1.577089220f63dc662b4fc4a60abe1b48", CodeFormat1},
		"group path":   {new(GroupPath), "Admin", CodeBadGroup},
	}
	for name, tc := range refused {
		t.Run(name, func(t *testing.T) {
			assertRefused(t, tc.into.UnmarshalText([]byte(tc.text)), tc.code, tc.text)
		})
	}
	if owner != decoded.Ref.Owner {
		t.Fatal("a refused text changed the value")
	}
}
