package keysmith

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"

	"github.com/strahe/go-keysmith/internal/nfc"
)

type passwordResult struct {
	Commitment     string `json:"commitment"`
	GroupKeySHA256 string `json:"groupKeySHA256"`
	PieceKeySHA256 string `json:"pieceKeySHA256"`
}

func TestPasswordCompatibility(t *testing.T) {
	var fixture struct {
		Cases []struct {
			Name  string `json:"name"`
			Input string `json:"input"`
			NFC15 string `json:"nfc15"`
			NFC17 string `json:"nfc17"`
		} `json:"cases"`
		Results map[string]passwordResult `json:"results"`
	}
	data, err := os.ReadFile("testdata/password-compat.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(data, &fixture); err != nil {
		t.Fatal(err)
	}
	if len(fixture.Cases) != 3 {
		t.Fatal("expected both Todhri spellings and the Latin control")
	}

	var piece pieceVector
	vector(t, "piece", &piece)
	labels, err := ParsePieceLabels(piece.Metadata)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range fixture.Cases {
		t.Run(tc.Name, func(t *testing.T) {
			password := unhex(t, tc.Input)
			if got := nfc.Normalize(password, false); hex.EncodeToString(got) != tc.NFC17 {
				t.Fatal("Unicode 17 normalization differs from the historical result")
			}
			if got := nfc.Normalize(password, true); hex.EncodeToString(got) != tc.NFC15 {
				t.Fatal("Unicode 15 normalization differs from the historical result")
			}
			current, legacy := fixture.Results[tc.NFC17], fixture.Results[tc.NFC15]
			checkPasswordKey(t, labels, current, 2, WithPassword(password))
			checkPasswordKey(t, labels, legacy, 2, WithPassword(password), WithLegacyUnicode15())

			// A trusted commitment can identify either spelling with one signature.
			for _, want := range []passwordResult{current, legacy} {
				commitment, err := ParseCommitment(want.Commitment)
				if err != nil {
					t.Fatal(err)
				}
				checkPasswordKey(t, labels, want, 1, WithPassword(password), WithCommitment(commitment))
				if tc.NFC15 == tc.NFC17 {
					break
				}
			}
		})
	}
}

func checkPasswordKey(t *testing.T, labels PieceLabels, want passwordResult, calls int, opts ...DeriveOption) {
	t.Helper()
	signer, ref := owner(t)
	key, err := DeriveGroupKey(t.Context(), signer, ref, opts...)
	if err != nil {
		t.Fatal(err)
	}
	defer key.Destroy()
	if signer.calls != calls {
		t.Fatalf("signed %d times, want %d", signer.calls, calls)
	}
	groupSum := sha256.Sum256(key.secret.key[:])
	if key.Commitment().String() != want.Commitment || hex.EncodeToString(groupSum[:]) != want.GroupKeySHA256 {
		t.Fatal("group key or commitment differs from the historical result")
	}
	piece, err := key.OpenPiece(labels)
	if err != nil {
		t.Fatal(err)
	}
	pieceSum := sha256.Sum256(piece)
	clear(piece)
	if hex.EncodeToString(pieceSum[:]) != want.PieceKeySHA256 {
		t.Fatal("piece key differs from the historical result")
	}
}

func TestPasswordRecoveryCommitmentMismatch(t *testing.T) {
	signer, ref := owner(t)
	const password = "\U000105d2\u0307"
	key, err := DeriveGroupKey(t.Context(), signer, ref, WithPassword([]byte(password)), WithCommitment(Commitment{}))
	assertRefused(t, err, CodeCommitmentMismatch, password)
	if key != nil || signer.calls != 1 {
		t.Fatal("mismatch must return no key and request only one signature")
	}
}

func TestLegacyUnicode15Options(t *testing.T) {
	for _, opts := range [][]DeriveOption{
		{WithLegacyUnicode15()},
		{WithPassword([]byte("test")), WithCommitment(Commitment{}), WithLegacyUnicode15()},
	} {
		signer, ref := owner(t)
		key, err := DeriveGroupKey(t.Context(), signer, ref, opts...)
		assertRefused(t, err, CodeMalformed)
		if key != nil || signer.calls != 0 {
			t.Fatal("invalid legacy options must fail before signing")
		}
	}
}
