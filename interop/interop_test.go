package interop_test

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/decred/dcrd/dcrec/secp256k1/v4/ecdsa"
	ks "github.com/strahe/go-keysmith"
)

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

func unhex(s string) []byte { return must(hex.DecodeString(strings.TrimPrefix(s, "0x"))) }

func fixture(t *testing.T, file string, to any) {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "testdata", file))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(data, to); err != nil {
		t.Fatal(err)
	}
}

type suite struct {
	peers        map[string]string
	owner, a, b  wallet
	ref          ks.GroupKeyRef
	cid          []byte
	now, expires time.Time
	network      uint64
}

type wallet struct {
	Address    ks.Address
	PrivateKey string
}

func (w wallet) Sign(_ context.Context, req ks.SignRequest) ([]byte, error) {
	k := secp256k1.PrivKeyFromBytes(unhex(w.PrivateKey))
	defer k.Zero()
	hash := req.Digest()
	sig := ecdsa.SignCompact(k, hash[:], false)
	return append(sig[1:], sig[0]-27), nil
}

// Keep each Go peer in its own module so the build list for one cannot
// change the CBOR version used by another.
func build(t *testing.T, dir, module, version, cbor string) string {
	t.Helper()
	run := func(args ...string) []byte {
		cmd := exec.CommandContext(t.Context(), "go", args...)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(), "GOWORK=off", "CGO_ENABLED=0")
		if dir == "curio" && os.Getenv("CURIO_GOMODCACHE") != "" {
			cmd.Env = append(cmd.Env, "GOMODCACHE="+os.Getenv("CURIO_GOMODCACHE"))
		}
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("build %s: %v\n%s", dir, err, out)
		}
		return out
	}
	bin := filepath.Join(t.TempDir(), dir)
	run("build", "-mod=readonly", "-o", bin, ".")
	deps := string(run("list", "-mod=readonly", "-deps", "-f", "{{with .Module}}{{.Path}}@{{.Version}}{{end}}", "."))
	for _, want := range []string{module + "@" + version, "github.com/fxamacker/cbor/v2@" + cbor} {
		if !strings.Contains("\n"+deps, "\n"+want+"\n") {
			t.Fatalf("%s: expected %s in build list", dir, want)
		}
	}
	return bin
}

func (s *suite) call(t *testing.T, name string, in map[string]any, out any) {
	t.Helper()
	var cmd *exec.Cmd
	if name == "typescript" {
		cmd = exec.CommandContext(t.Context(), "node", "typescript/driver.mjs")
	} else {
		cmd = exec.CommandContext(t.Context(), s.peers[name])
	}
	cmd.Stdin = bytes.NewReader(must(json.Marshal(in)))
	cmd.Stderr = os.Stderr
	b, err := cmd.Output()
	if err != nil {
		t.Fatalf("%s operation failed: %v", name, err)
	}
	if err := json.Unmarshal(b, out); err != nil {
		t.Fatalf("%s: %v", name, err)
	}
}

func TestInteroperability(t *testing.T) {
	var v struct {
		Keys             map[string]wallet
		GroupKeyID       ks.GroupKeyID
		ChainID          uint64 `json:"chainId,string"`
		Now, RootExpires int64
		Digests          []struct{ Message struct{ PieceCID string } }
	}
	fixture(t, "claims-vectors.json", &v)
	s := &suite{
		network: v.ChainID, owner: v.Keys["owner"], a: v.Keys["A"], b: v.Keys["B"],
		ref: ks.GroupKeyRef{Owner: v.Keys["owner"].Address, GroupKeyID: v.GroupKeyID},
		cid: unhex(v.Digests[2].Message.PieceCID), now: time.Unix(v.Now, 0), expires: time.Unix(v.RootExpires, 0),
		peers: map[string]string{
			"curio": build(t, "curio", "github.com/filecoin-project/curio", "v1.29.5", "v2.9.0"),
			"fee":   build(t, "fee", "github.com/filecoin-project/go-fee", "v0.6.0", "v2.10.0"),
		},
	}
	t.Run("passwords", s.passwords)
	t.Run("go-format2", s.goFormat2Envelope)
	t.Run("owner", s.ownerRecovery)
	t.Run("grant-extensions", s.extensions)
	t.Run("sharing", s.sharing)
}

func (s *suite) seal(t *testing.T, key []byte, labels ks.PieceLabels) []byte {
	t.Helper()
	return s.sealWithMetadata(t, key, labels.AppMetadata())
}

func (s *suite) sealWithMetadata(t *testing.T, key []byte, labels map[string]any) []byte {
	t.Helper()
	var out struct{ Envelope []byte }
	s.call(t, "fee", map[string]any{"op": "seal", "plaintext": "shared data", "key": key, "labels": labels}, &out)
	if len(out.Envelope) == 0 {
		t.Fatal("empty FEE object")
	}
	return out.Envelope
}

func (s *suite) read(t *testing.T, envelope []byte) ks.PieceLabels {
	t.Helper()
	return must(ks.ParsePieceLabels(s.appMetadata(t, envelope)))
}

func (s *suite) appMetadata(t *testing.T, envelope []byte) map[string]any {
	t.Helper()
	var out struct{ Labels map[string]any }
	s.call(t, "fee", map[string]any{"op": "read", "envelope": envelope}, &out)
	return out.Labels
}

func (s *suite) open(t *testing.T, key, envelope []byte, want string) {
	t.Helper()
	var out struct {
		Accepted  *bool
		Plaintext string
	}
	s.call(t, "fee", map[string]any{"op": "open", "key": key, "envelope": envelope}, &out)
	if out.Accepted == nil || *out.Accepted != (want != "") || out.Plaintext != want {
		t.Fatal("unexpected FEE decryption result")
	}
}

func (s *suite) curio(t *testing.T, header string, cid, envelope []byte, want bool) {
	t.Helper()
	var out struct{ Accepted *bool }
	s.call(t, "curio", map[string]any{"pieceCID": cid, "header": header, "envelope": envelope, "chainID": s.network, "now": s.now.Unix()}, &out)
	if out.Accepted == nil || *out.Accepted != want {
		t.Fatalf("unexpected Curio result, expected acceptance=%t", want)
	}
}

func (s *suite) passwords(t *testing.T) {
	var v struct {
		Cases   []struct{ Input, NFC15, NFC17 string }
		Results map[string]struct {
			Commitment, Plaintext string
			Envelope              []byte
		}
	}
	fixture(t, "password-compat.json", &v)
	derive := func(input []byte, opts ...ks.DeriveOption) *ks.GroupKey {
		k := must(ks.DeriveGroupKey(t.Context(), s.owner, s.ref, append(opts, ks.WithPassword(input))...))
		t.Cleanup(k.Destroy)
		return k
	}
	compare := func(password []byte, k *ks.GroupKey) {
		var result struct{ Commitment string }
		s.call(t, "typescript", map[string]any{"op": "derive", "password": string(password)}, &result)
		if result.Commitment != k.Commitment().String() {
			t.Fatal("different commitment for the same password")
		}
	}
	if len(v.Cases) != 3 {
		t.Fatal("expected both Todhri spellings and a Latin control")
	}
	for _, c := range v.Cases {
		input := unhex(c.Input)
		current := derive(input)
		compare(input, current)
		if current.Commitment().String() != v.Results[c.NFC17].Commitment {
			t.Fatal("Unicode 17 changed")
		}
		for _, legacy := range []bool{false, true} {
			nfc := c.NFC17
			if legacy {
				nfc = c.NFC15
			}
			result := v.Results[nfc]
			if len(result.Envelope) == 0 {
				if c.NFC15 != c.NFC17 {
					t.Fatal("missing historical envelope")
				}
				continue
			}
			labels := s.read(t, result.Envelope)
			commitment := must(ks.ParseCommitment(result.Commitment))
			with := derive(input, ks.WithCommitment(commitment))
			without := current
			if legacy {
				without = derive(input, ks.WithLegacyUnicode15())
			}
			for _, k := range []*ks.GroupKey{with, without} {
				key := must(k.OpenPiece(labels))
				s.open(t, key, result.Envelope, result.Plaintext)
			}
			if legacy && c.NFC15 != c.NFC17 {
				s.open(t, must(current.OpenPiece(labels)), result.Envelope, "")
			}
		}
	}
	for _, input := range []string{"a" + strings.Repeat("\u0305", 31) + "\u0323", "a\u034f" + strings.Repeat("\u0301", 100)} {
		compare([]byte(input), derive([]byte(input)))
	}
}
