package keysmith

import (
	"bytes"
	"encoding/json"
	"testing"
	"time"
)

func TestGoFormat2Sharing(t *testing.T) {
	const digest = "b80ab0188c930aa3017a02672cf05da16a72f88a16bed257aa64020004b559b5"
	var v struct {
		Now         int64
		ChainID     uint64
		PieceCID    []byte
		Labels      PieceLabels
		GroupBearer Address
		Recipient   struct {
			Address    Address
			PrivateKey string
		}
		Grants            map[Node][]byte
		Delivery          []byte
		PiecePresentation []byte
		ScopePresentation []byte
	}
	if err := json.Unmarshal(readVectorFile(t, "testdata/go-format2.json", digest), &v); err != nil {
		t.Fatal(err)
	}

	now := time.Unix(v.Now, 0)
	recipient := unhex(t, v.Recipient.PrivateKey)
	labels := v.Labels.ClaimLabels()
	opened, err := OpenDelivery(recipient, v.Delivery, OpenOptions{Now: now, Piece: labels})
	if err != nil {
		t.Fatal(err)
	}
	defer opened.Key.Destroy()
	ref := GroupKeyRef{Owner: v.Labels.Owner, GroupKeyID: v.Labels.GroupKeyID}
	group, piece := GroupNode(mustGroup(t, "team")), PieceNode(v.Labels.Salt)
	if opened.Expired || len(opened.Chain.Links) != 2 || opened.Chain.Links[0].Node != group {
		t.Fatal("expected a live group-to-piece delegation")
	}
	if opened.Claim.Descriptor != NewDescriptor(ref, piece) || opened.Claim.Bearer != v.Recipient.Address {
		t.Fatal("unexpected delegated piece claim")
	}

	opts := VerifyOptions{ChainID: v.ChainID, Now: now, PieceCID: v.PieceCID, Piece: labels}
	single, err := VerifyPresentation(v.PiecePresentation, opts)
	if err != nil || single != opened.Claim {
		t.Fatalf("piece presentation does not match the delivery: %v", err)
	}
	scope, err := VerifyPresentation(v.ScopePresentation, opts)
	if err != nil || scope.Descriptor != NewDescriptor(ref, group) || scope.Bearer != v.GroupBearer {
		t.Fatalf("unexpected scope presentation: %v", err)
	}

	want, err := opened.Key.OpenPiece(v.Labels)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(want)
	for _, node := range []Node{{}, group, piece} {
		t.Run(node.String(), func(t *testing.T) {
			held, err := Unwrap(recipient, v.Grants[node])
			if err != nil {
				t.Fatal(err)
			}
			defer held.Destroy()
			got, err := held.OpenPiece(v.Labels)
			defer clear(got)
			if err != nil || held.Descriptor() != NewDescriptor(ref, node) || !bytes.Equal(got, want) {
				t.Fatalf("grant does not recover the delivered piece key: %v", err)
			}
		})
	}
}
