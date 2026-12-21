package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/filecoin-project/go-fee"
	"github.com/filecoin-project/go-fee/aesstream"
)

func main() {
	var in struct {
		Op        string         `json:"op"`
		Key       []byte         `json:"key"`
		Envelope  []byte         `json:"envelope"`
		Labels    map[string]any `json:"labels"`
		Plaintext string         `json:"plaintext"`
	}
	dec := json.NewDecoder(os.Stdin)
	dec.DisallowUnknownFields()
	dec.UseNumber()
	if dec.Decode(&in) != nil || dec.Decode(new(any)) != io.EOF {
		fail("invalid input")
	}

	var result map[string]any
	switch in.Op {
	case "seal":
		version, ok := in.Labels["foc/v"].(json.Number)
		if !ok {
			fail("missing or invalid label version")
		}
		v, err := version.Int64()
		if err != nil {
			fail("invalid label version")
		}
		in.Labels["foc/v"] = v
		r, _, err := fee.EncryptWithCEK(strings.NewReader(in.Plaintext), in.Key, nil, fee.WithAppMetadata(in.Labels))
		if err != nil {
			fail("cannot create envelope")
		}
		envelope, err := io.ReadAll(r)
		if closeErr := r.Close(); err != nil || closeErr != nil {
			fail("cannot seal plaintext")
		}
		result = map[string]any{"envelope": envelope}
	case "read":
		labels, err := fee.AppMetadata(bytes.NewReader(in.Envelope), int64(len(in.Envelope)))
		if err != nil {
			fail("cannot read envelope labels")
		}
		result = map[string]any{"labels": labels}
	case "open":
		r, err := fee.DecryptWithCEK(bytes.NewReader(in.Envelope), in.Key)
		if err != nil {
			fail("cannot open envelope")
		}
		plaintext, err := io.ReadAll(r)
		if closer, ok := r.(io.Closer); ok && closer.Close() != nil {
			fail("cannot close plaintext reader")
		}
		switch {
		case errors.Is(err, aesstream.ErrCorrupted):
			result = map[string]any{"accepted": false}
		case err != nil:
			fail("cannot read plaintext")
		default:
			result = map[string]any{"accepted": true, "plaintext": string(plaintext)}
		}
	default:
		fail("unknown operation")
	}
	if json.NewEncoder(os.Stdout).Encode(result) != nil {
		fail("cannot write result")
	}
}

func fail(message string) {
	fmt.Fprintln(os.Stderr, "fee:", message)
	os.Exit(1)
}
