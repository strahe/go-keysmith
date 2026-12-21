package interop_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"slices"
	"strings"
	"testing"
	"time"

	ks "github.com/strahe/go-keysmith"
)

type exchange struct {
	Delivery, Grant          []byte
	PieceHeader, ScopeHeader string
}

func payload(header string) []byte {
	return must(base64.RawURLEncoding.DecodeString(strings.TrimPrefix(header, "FOC-Grant ")))
}

func (s *suite) sharing(t *testing.T) {
	seen := map[string]bool{}
	checked := func(w wallet) ks.Signer {
		return ks.SignerFunc(func(ctx context.Context, req ks.SignRequest) ([]byte, error) {
			if !seen[req.PrimaryType()] {
				var out struct{ Digest []byte }
				s.call(t, "typescript", map[string]any{"op": "typed", "typed": req.TypedData()}, &out)
				digest := req.Digest()
				if !bytes.Equal(digest[:], out.Digest) {
					t.Fatalf("%s wallet payload disagrees with digest", req.PrimaryType())
				}
				seen[req.PrimaryType()] = true
			}
			return w.Sign(ctx, req)
		})
	}
	root := must(ks.DeriveGroupKey(t.Context(), checked(s.owner), s.ref))
	defer root.Destroy()
	group := must(ks.ParseGroupPath("admin/finance"))
	key, labels, err := root.NewPiece(must(ks.ParseGroupPath("admin/finance/clerks")))
	if err != nil {
		t.Fatal(err)
	}
	defer clear(key)
	envelope := s.seal(t, key, labels)
	chain, team, err := root.IssueClaim(t.Context(), checked(s.owner), ks.RootClaimOptions{
		ChainID: s.network, Expires: s.expires,
		ClaimSpec: ks.ClaimSpec{Now: s.now, Node: ks.GroupNode(group), Bearer: s.a.Address, MaxDepth: 1},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer team.Destroy()
	sub, single, err := team.Delegate(t.Context(), checked(s.a), chain, ks.ClaimSpec{
		Now: s.now, Bearer: s.b.Address, Node: ks.PieceNode(labels.Salt), PieceCID: s.cid, Piece: labels.ClaimLabels(),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer single.Destroy()
	pk := must(ks.AgreementPublicKey(unhex(s.b.PrivateKey)))
	grant := must(single.WrapTo(pk))
	opts := ks.HeaderOptions{Now: s.now, ExpiresIn: 120 * time.Second}
	g := exchange{
		Delivery:    must((ks.Delivery{Chain: sub, Grant: grant}).MarshalBinary()),
		Grant:       must(grant.MarshalBinary()),
		PieceHeader: must(sub.AuthorizationHeader(t.Context(), checked(s.b), s.cid, opts)),
		ScopeHeader: must(chain.ScopeAuthorizationHeader(t.Context(), checked(s.a), opts)),
	}
	if len(seen) != 4 {
		t.Fatal("not all signing requests were checked")
	}
	var js exchange
	s.call(t, "typescript", map[string]any{"op": "issue", "labels": labels.AppMetadata(), "cid": s.cid}, &js)
	if js.PieceHeader != g.PieceHeader || js.ScopeHeader != g.ScopeHeader {
		t.Fatal("deterministic authorization headers differ")
	}

	t.Run("Go-to-TypeScript", func(t *testing.T) {
		var inspected struct{ PieceHeader string }
		s.call(t, "typescript", map[string]any{"op": "inspect", "delivery": g.Delivery, "cid": s.cid}, &inspected)
		if inspected.PieceHeader != g.PieceHeader {
			t.Fatal("unexpected header after inspection")
		}
		s.curio(t, inspected.PieceHeader, s.cid, envelope, true)
		read := s.read(t, envelope)
		var out struct{ Key []byte }
		s.call(t, "typescript", map[string]any{
			"op": "open", "delivery": g.Delivery, "grant": g.Grant, "cid": s.cid, "labels": read.AppMetadata(),
			"pieceHeader": g.PieceHeader, "scopeHeader": g.ScopeHeader,
		}, &out)
		s.open(t, out.Key, envelope, "shared data")
	})
	t.Run("TypeScript-to-Go", func(t *testing.T) {
		info := must(ks.InspectDelivery(s.b.Address, js.Delivery, s.now))
		if info.Expired || info.Owner != s.ref.Owner || !slices.Equal(info.UncheckedLinks, []int{1}) {
			t.Fatal("unexpected inspection")
		}
		header := must(info.Chain.AuthorizationHeader(t.Context(), s.b, s.cid, opts))
		if header != js.PieceHeader {
			t.Fatal("unexpected header after inspection")
		}
		s.curio(t, header, s.cid, envelope, true)
		read := s.read(t, envelope)
		for _, h := range []string{js.PieceHeader, js.ScopeHeader} {
			wire := payload(h)
			p := must(ks.ParsePresentation(wire))
			if !bytes.Equal(wire, must(p.MarshalBinary())) {
				t.Fatal("presentation bytes changed")
			}
			must(ks.VerifyPresentation(wire, ks.VerifyOptions{PieceCID: s.cid, Piece: read.ClaimLabels(), Now: s.now, ChainID: s.network}))
		}
		opened := must(ks.OpenDelivery(unhex(s.b.PrivateKey), js.Delivery, ks.OpenOptions{Now: s.now, Piece: read.ClaimLabels()}))
		defer opened.Key.Destroy()
		if _, ok := opened.Grant.Info["note"].(ks.RawGrantField); !ok {
			t.Fatal("missing TypeScript extension with array and map keys")
		}
		if opened.Expired || !bytes.Equal(js.Delivery, must(opened.MarshalBinary())) || !bytes.Equal(js.Grant, must(opened.Grant.MarshalBinary())) {
			t.Fatal("delivery or grant bytes changed")
		}
		bare := must(ks.Unwrap(unhex(s.b.PrivateKey), js.Grant))
		defer bare.Destroy()
		for _, h := range []*ks.HeldKey{bare, opened.Key} {
			s.open(t, must(h.OpenPiece(read)), envelope, "shared data")
		}
		expired := must(ks.OpenDelivery(unhex(s.b.PrivateKey), js.Delivery, ks.OpenOptions{Now: s.expires, Piece: read.ClaimLabels()}))
		defer expired.Key.Destroy()
		if !expired.Expired {
			t.Fatal("expected expired chain")
		}
		s.open(t, must(expired.Key.OpenPiece(read)), envelope, "shared data")
	})
	t.Run("scope", func(t *testing.T) {
		s.curio(t, g.ScopeHeader, s.cid, envelope, true)
		otherCID := bytes.Clone(s.cid)
		otherCID[len(otherCID)-1] ^= 1
		s.curio(t, g.PieceHeader, otherCID, envelope, false)
		for _, name := range []string{"admin/finance", "admin/legal"} {
			other, meta, err := root.NewPiece(must(ks.ParseGroupPath(name)))
			if err != nil {
				t.Fatal(err)
			}
			s.curio(t, g.ScopeHeader, otherCID, s.seal(t, other, meta), name == "admin/finance")
			clear(other)
		}
		wider, k, err := root.IssueClaim(t.Context(), s.owner, ks.RootClaimOptions{
			ClaimSpec: ks.ClaimSpec{Now: s.now, Bearer: s.a.Address, MaxDepth: 1}, ChainID: s.network, Expires: s.expires,
		})
		if err != nil {
			t.Fatal(err)
		}
		k.Destroy()
		p := must(ks.ParsePresentation(payload(g.ScopeHeader)))
		p.Chain = wider
		swapped := "FOC-Grant " + base64.RawURLEncoding.EncodeToString(must(p.MarshalBinary()))
		s.curio(t, swapped, s.cid, envelope, false)
	})
}

func (s *suite) extensions(t *testing.T) {
	var v struct{ Grant struct{ CBOR string } }
	fixture(t, "vectors.json", &v)
	grant := must(ks.ParseGrant(unhex(v.Grant.CBOR)))
	check := func(data []byte, accept bool) {
		var result struct {
			Accepted *bool
			Grant    []byte
		}
		s.call(t, "typescript", map[string]any{"op": "grant", "grant": data}, &result)
		_, err := ks.ParseGrant(data)
		if result.Accepted == nil || *result.Accepted != accept || (err == nil) != accept || accept && !bytes.Equal(result.Grant, data) {
			t.Fatal("grant acceptance or encoding differs")
		}
	}
	grant.Info = map[string]any{"a": []any{float64(2), 1.5, 3 * 0x1p-24, map[any]any{"aa": false, "z": 1, 3: []byte{2}}}, "weight": float64(1<<53 - 1)}
	check(must(grant.MarshalBinary()), true)
	// In the other direction, forward a map keyed by [1, 2] and {"k": 3}.
	grant.Info = map[string]any{"note": ks.RawGrantField(unhex("a2820102f5a1616b03f4"))}
	check(must(grant.MarshalBinary()), true)
	grant.Info = map[string]any{"weight": float64(2)}
	original := must(grant.MarshalBinary())
	check(original, true)
	prefix := original[:len(original)-1]
	for _, encoding := range [][]byte{{0xf9, 0x40, 0}, {0x1b, 0, 0x20, 0, 0, 0, 0, 0, 0}} {
		check(append(bytes.Clone(prefix), encoding...), false)
	}
}
