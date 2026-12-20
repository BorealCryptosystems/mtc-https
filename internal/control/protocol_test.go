// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package control

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"testing"
)

var testOperationID = base64.RawURLEncoding.EncodeToString([]byte("0123456789abcdef"))

func TestRequestDecoderRejectsAmbiguousAndUnrelatedFields(t *testing.T) {
	valid := []byte(`{"version":1,"operationID":"` + testOperationID + `","operation":"status"}`)
	request, err := DecodeRequest(valid)
	if err != nil || request.Operation != "status" {
		t.Fatalf("valid status was rejected: %v", err)
	}
	for _, input := range [][]byte{
		[]byte(`{"version":1,"version":1,"operationID":"` + testOperationID + `","operation":"status"}`),
		[]byte(`{"version":1,"operationID":"` + testOperationID + `","operation":"status","privateKey":"secret"}`),
		append(bytes.Clone(valid), []byte(`{}`)...),
		[]byte(`{"version":2,"operationID":"` + testOperationID + `","operation":"status"}`),
		[]byte(`{"version":1,"operationID":"not-base64","operation":"status"}`),
	} {
		if _, err := DecodeRequest(input); !errors.Is(err, ErrFrame) {
			t.Fatalf("invalid input accepted: %s", input)
		}
	}
}

func TestFrameBoundsAndTruncation(t *testing.T) {
	var buffer bytes.Buffer
	if err := WriteFrame(&buffer, []byte("hello")); err != nil {
		t.Fatal(err)
	}
	data, err := ReadFrame(&buffer)
	if err != nil || string(data) != "hello" {
		t.Fatalf("round trip: %q, %v", data, err)
	}
	if err := WriteFrame(io.Discard, make([]byte, MaxFrameBytes+1)); !errors.Is(err, ErrFrame) {
		t.Fatal("oversized frame accepted")
	}
	for _, encoded := range [][]byte{{0, 0, 0, 5, 'a'}, {0, 0, 0, 0}, {0xff, 0xff, 0xff, 0xff}} {
		if _, err := ReadFrame(bytes.NewReader(encoded)); !errors.Is(err, ErrFrame) {
			t.Fatal("truncated or oversized frame accepted")
		}
	}
	response, err := json.Marshal(Response{Version: 1, Code: "ok"})
	if err != nil || !json.Valid(response) {
		t.Fatal("invalid response encoding")
	}
}
