// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package control

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"testing"
)

func FuzzReadFrame(f *testing.F) {
	for _, frame := range [][]byte{
		nil, {0, 0, 0, 0}, {0, 0, 0, 1, 'a', 'b'}, {0, 0, 0, 4, 'a'},
		{0, 48, 0, 1}, {255, 255, 255, 255},
	} {
		f.Add(frame)
	}
	f.Fuzz(func(t *testing.T, frame []byte) {
		r := bytes.NewReader(frame)
		payload, err := ReadFrame(r)
		var size uint32
		if len(frame) >= 4 {
			size = binary.BigEndian.Uint32(frame)
		}
		complete := size > 0 && size <= MaxFrameBytes && int64(size)+4 <= int64(len(frame))
		if !complete {
			if !errors.Is(err, ErrFrame) || payload != nil {
				t.Fatal("invalid frame was not refused cleanly")
			}
			return
		}
		if err != nil || !bytes.Equal(payload, frame[4:4+size]) || r.Len() != len(frame)-4-int(size) {
			t.Fatal("frame boundary or payload changed")
		}
		var encoded bytes.Buffer
		if WriteFrame(&encoded, payload) != nil || !bytes.Equal(encoded.Bytes(), frame[:4+size]) {
			t.Fatal("frame round trip changed bytes")
		}
	})
}

func FuzzDecodeRequest(f *testing.F) {
	for _, op := range []string{"status", "installStandalone", "attachRelative", "putChallenge", "deleteChallenge"} {
		raw, err := json.Marshal(Request{Version: Version, OperationID: testOperationID, Operation: op})
		if err != nil {
			f.Fatal(err)
		}
		f.Add(raw)
		f.Add(append(bytes.Clone(raw[:len(raw)-1]), []byte(`,"version":1}`)...))
	}
	f.Add([]byte(`{"version":1,"operation":[]}`))
	f.Add([]byte(`{}{}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		req, err := DecodeRequest(data)
		if err != nil {
			if !errors.Is(err, ErrFrame) || req != (Request{}) {
				t.Fatal("partial request escaped rejection")
			}
			return
		}
		if len(data) > MaxFrameBytes || req.Version != Version || !validOperationID(req.OperationID) {
			t.Fatal("invalid envelope accepted")
		}
		normalized, err := json.Marshal(req)
		if err != nil {
			t.Fatal(err)
		}
		// Escaping HTML-sensitive characters may expand a valid request
		// beyond the frame limit on re-encoding.
		if len(normalized) > MaxFrameBytes {
			if _, err := DecodeRequest(normalized); !errors.Is(err, ErrFrame) {
				t.Fatal("oversized JSON accepted")
			}
			return
		}
		again, err := DecodeRequest(normalized)
		if err != nil || again != req {
			t.Fatal("request changed after JSON round trip")
		}
		if _, err := DecodeRequest(append(normalized, '{', '}')); err == nil {
			t.Fatal("trailing object accepted")
		}
		duplicate := append(normalized[:len(normalized)-1], []byte(`,"operation":"status"}`)...)
		if _, err := DecodeRequest(duplicate); err == nil {
			t.Fatal("duplicate field accepted")
		}
	})
}
