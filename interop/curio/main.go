package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/filecoin-project/curio/lib/keysmith"
)

func main() {
	var in struct {
		Header   string  `json:"header"`
		PieceCID []byte  `json:"pieceCID"`
		Envelope []byte  `json:"envelope"`
		ChainID  *uint64 `json:"chainID"`
		Now      *int64  `json:"now"`
	}
	dec := json.NewDecoder(os.Stdin)
	dec.DisallowUnknownFields()
	if dec.Decode(&in) != nil || dec.Decode(new(any)) != io.EOF ||
		!strings.HasPrefix(in.Header, "FOC-Grant ") || len(in.PieceCID) == 0 ||
		in.ChainID == nil || in.Now == nil || *in.Now < 0 {
		fail("invalid input")
	}

	req := &http.Request{Header: make(http.Header)}
	req.Header.Set("Authorization", in.Header)
	raw, err := keysmith.Credential(req)
	if err != nil {
		fail("cannot decode credential")
	}
	labels, err := keysmith.LabelsFromPrefix(in.Envelope)
	if err != nil {
		fail("cannot read envelope labels")
	}
	chainID := new(big.Int).SetUint64(*in.ChainID)
	_, err = keysmith.VerifyPresentation(raw, in.PieceCID, labels.Piece(), chainID, time.Unix(*in.Now, 0))
	if err != nil && !errors.Is(err, keysmith.ErrInvalidGrant) {
		fail("verification failed unexpectedly")
	}
	if json.NewEncoder(os.Stdout).Encode(map[string]bool{"accepted": err == nil}) != nil {
		fail("cannot write result")
	}
}

func fail(message string) {
	fmt.Fprintln(os.Stderr, "curio:", message)
	os.Exit(1)
}
