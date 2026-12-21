package interop_test

import (
	"testing"
	"time"

	ks "github.com/strahe/go-keysmith"
)

func (s *suite) goFormat2Envelope(t *testing.T) {
	var v struct {
		Owner, Recipient wallet
		DataSet          map[string]string
		Labels           ks.PieceLabels
		Envelope         []byte
		Plaintext        string
		Delivery         []byte
		Now              int64
	}
	fixture(t, "go-format2.json", &v)
	labels := s.read(t, v.Envelope)
	id, ok, err := ks.GroupKeyIDOf(v.DataSet)
	if err != nil || !ok || id != labels.GroupKeyID || labels != v.Labels {
		t.Fatal("historical envelope labels or data set ID changed")
	}
	commitment, ok, err := ks.CommitmentOf(v.DataSet)
	if err != nil || !ok {
		t.Fatal("cannot read the historical data set commitment")
	}
	ref := ks.GroupKeyRef{Owner: v.Owner.Address, GroupKeyID: id}
	root := must(ks.DeriveGroupKey(t.Context(), v.Owner, ref, ks.WithCommitment(commitment)))
	defer root.Destroy()
	key := must(root.OpenPiece(labels))
	defer clear(key)
	s.open(t, key, v.Envelope, v.Plaintext)

	later := time.Unix(v.Now, 0).Add(24 * time.Hour)
	opened := must(ks.OpenDelivery(unhex(v.Recipient.PrivateKey), v.Delivery, ks.OpenOptions{
		Now: later, Piece: labels.ClaimLabels(),
	}))
	defer opened.Key.Destroy()
	if !opened.Expired {
		t.Fatal("expected the historical claim to have expired")
	}
	delivered := must(opened.Key.OpenPiece(labels))
	defer clear(delivered)
	s.open(t, delivered, v.Envelope, v.Plaintext)
}
