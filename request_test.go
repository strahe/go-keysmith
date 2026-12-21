package keysmith

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"strings"
	"testing"
	"time"
)

func requestExample(t *testing.T) (ClaimChain, *walletSigner, VerifyOptions) {
	t.Helper()
	var v claimVectors
	readClaimVectors(t, &v)
	chain := v.example(t)
	labels := NewPieceLabels(chain.Ref, Salt{1}, mustGroup(t, "agent-memory"))
	return chain, v.wallet(t, "B"), VerifyOptions{
		PieceCID: unhex(t, v.Digests[2].Message.PieceCID),
		Piece:    labels.ClaimLabels(), ChainID: v.ChainID, Now: time.Unix(v.Now, 0),
	}
}

func parseRequestHeader(t *testing.T, header string) ([]byte, Presentation) {
	t.Helper()
	token, ok := strings.CutPrefix(header, "FOC-Grant ")
	if !ok {
		t.Fatal("missing FOC-Grant scheme")
	}
	data, err := base64.RawURLEncoding.DecodeString(token)
	if err != nil {
		t.Fatal(err)
	}
	p, err := ParsePresentation(data)
	if err != nil {
		t.Fatal(err)
	}
	return data, p
}

func TestPieceHeaderSnapshotsInputs(t *testing.T) {
	chain, wallet, check := requestExample(t)
	cid := bytes.Clone(check.PieceCID)
	signer := SignerFunc(func(ctx context.Context, req SignRequest) ([]byte, error) {
		cid[0] ^= 1
		chain.Links[0].Bearer = Address{}
		return wallet.Sign(ctx, req)
	})
	header, err := chain.AuthorizationHeader(t.Context(), signer, cid, HeaderOptions{Now: check.Now})
	if err != nil {
		t.Fatal(err)
	}
	data, p := parseRequestHeader(t, header)
	piece, ok := p.Request.(PieceRequest)
	if !ok || !bytes.Equal(piece.PieceCID, check.PieceCID) || !piece.Expires.Equal(check.Now.Add(240*time.Second)) {
		t.Fatal("expected the original piece with the default expiration")
	}
	if _, err := VerifyPresentation(data, check); err != nil {
		t.Fatal(err)
	}
	check.PieceCID = cid
	_, err = VerifyPresentation(data, check)
	assertRefused(t, err, CodePieceMismatch)
}

func TestScopeHeader(t *testing.T) {
	chain, signer, check := requestExample(t)
	header, err := chain.ScopeAuthorizationHeader(t.Context(), signer, HeaderOptions{Now: check.Now, ExpiresIn: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	data, p := parseRequestHeader(t, header)
	scope, ok := p.Request.(ScopeRequest)
	if !ok || !scope.Expires.Equal(check.Now.Add(time.Minute)) {
		t.Fatal("expected a scope request with custom expiration")
	}
	if _, err := VerifyPresentation(data, check); err != nil {
		t.Fatal(err)
	}
	check.PieceCID[5] ^= 1
	check.Piece = NewPieceLabels(chain.Ref, Salt{2}, mustGroup(t, "agent-memory/notes")).ClaimLabels()
	if _, err := VerifyPresentation(data, check); err != nil {
		t.Fatal(err)
	}
	check.Piece[labelGroup] = "other"
	_, err = VerifyPresentation(data, check)
	assertRefused(t, err, CodeNotCovered)
}

func TestRequestWindow(t *testing.T) {
	chain, signer, check := requestExample(t)
	for _, tc := range []struct {
		seconds int
		code    Code
	}{
		{-61, CodeExpired}, {-60, ""}, {360, ""}, {361, CodeMalformed},
	} {
		expires := check.Now.Add(time.Duration(tc.seconds) * time.Second)
		_, err := chain.SignScopeRequest(t.Context(), signer, expires, check.Now)
		if tc.code != "" {
			assertRefused(t, err, tc.code)
		} else if err != nil {
			t.Fatalf("sign at offset %d: %v", tc.seconds, err)
		}

		// Create an otherwise valid request at its own clock time.
		req, err := chain.SignPieceRequest(t.Context(), signer, check.PieceCID, expires, expires)
		if err != nil {
			t.Fatal(err)
		}
		data, err := (Presentation{Chain: chain, Request: req}).MarshalBinary()
		if err != nil {
			t.Fatal(err)
		}
		_, err = VerifyPresentation(data, check)
		if tc.code != "" {
			assertRefused(t, err, tc.code)
		} else if err != nil {
			t.Fatalf("verify at offset %d: %v", tc.seconds, err)
		}
	}
}

func TestRequestRejectedBeforeSigning(t *testing.T) {
	chain, signer, check := requestExample(t)
	now := check.Now
	for _, cid := range [][]byte{nil, {}} {
		_, err := chain.SignPieceRequest(t.Context(), signer, cid, now.Add(time.Minute), now)
		assertRefused(t, err, CodeMalformed)
		_, err = chain.AuthorizationHeader(t.Context(), signer, cid, HeaderOptions{Now: now})
		assertRefused(t, err, CodeMalformed)
	}
	for _, d := range []time.Duration{-time.Second, time.Millisecond, 361 * time.Second} {
		_, err := chain.ScopeAuthorizationHeader(t.Context(), signer, HeaderOptions{Now: now, ExpiresIn: d})
		assertRefused(t, err, CodeMalformed)
	}
	_, err := chain.SignScopeRequest(t.Context(), signer, chain.Expires.Add(time.Minute), chain.Expires)
	assertRefused(t, err, CodeExpired)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	header, err := chain.AuthorizationHeader(ctx, signer, check.PieceCID, HeaderOptions{Now: now})
	if !errors.Is(err, context.Canceled) || header != "" || signer.calls != 0 {
		t.Fatalf("invalid or canceled request reached signer: %d calls, %v", signer.calls, err)
	}
}

func TestVerifyPresentationOwnerPresence(t *testing.T) {
	chain, signer, opts := requestExample(t)
	header, err := chain.AuthorizationHeader(t.Context(), signer, opts.PieceCID, HeaderOptions{Now: opts.Now})
	if err != nil {
		t.Fatal(err)
	}
	data, _ := parseRequestHeader(t, header)
	for _, tc := range []struct {
		owner any
		code  Code
	}{
		{nil, ""}, {false, ""}, {(Address{}).String(), CodeNotCovered}, {(Address{1}).String(), CodeNotCovered}, {"invalid", CodeMalformed}, {chain.Ref.Owner.String(), ""},
	} {
		opts.Piece[labelOwner] = tc.owner
		_, err := VerifyPresentation(data, opts)
		if tc.code != "" {
			assertRefused(t, err, tc.code)
		} else if err != nil {
			t.Fatal(err)
		}
	}
}
