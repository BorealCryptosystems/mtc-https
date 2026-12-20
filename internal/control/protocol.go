// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

// Package control implements the bounded local management protocol. It is
// transport-independent so the decoder can be tested without a Unix socket.
package control

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/BorealCryptosystems/mtc-https/internal/challenge"
)

const (
	Version       = 1
	MaxFrameBytes = 3 << 20
	MaxKeyBytes   = 64 << 10
	MaxBundle     = 1 << 20
)

var ErrFrame = errors.New("invalid local control frame")
var ErrUnavailable = errors.New("MTC local control operation unavailable")

type Request struct {
	Version            int    `json:"version"`
	OperationID        string `json:"operationID"`
	Operation          string `json:"operation"`
	Domain             string `json:"domain,omitempty"`
	Token              string `json:"token,omitempty"`
	Thumbprint         string `json:"thumbprint,omitempty"`
	Authorization      string `json:"authorization,omitempty"`
	Expires            string `json:"expires,omitempty"`
	PrivateKey         string `json:"privateKey,omitempty"`
	Standalone         string `json:"standalone,omitempty"`
	Relative           string `json:"relative,omitempty"`
	PolicyDigest       string `json:"policyDigest,omitempty"`
	ExpectedGeneration string `json:"expectedGeneration,omitempty"`
	ExpectedSerial     string `json:"expectedSerial,omitempty"`
	ExpectedTBSDigest  string `json:"expectedTBSDigest,omitempty"`
	ExpectedLandmarkID string `json:"expectedLandmarkID,omitempty"`
}

type Response struct {
	Version     int    `json:"version"`
	OperationID string `json:"operationID"`
	Code        string `json:"code"`
	Generation  string `json:"generation,omitempty"`
	Serial      string `json:"serial,omitempty"`
	TBSDigest   string `json:"tbsDigest,omitempty"`
	LandmarkID  string `json:"landmarkID,omitempty"`
	ActivatedAt string `json:"activatedAt,omitempty"`
	Stage       string `json:"stage,omitempty"`
}

// Installer owns durable credential state. Its operations must validate every
// untrusted field before changing state and be idempotent by operation ID.
type Installer interface {
	InstallStandalone(context.Context, Request) (Response, error)
	AttachRelative(context.Context, Request) (Response, error)
	Status(context.Context) (Response, error)
}

type Handler struct {
	Challenges       *challenge.Store
	Installer        Installer
	OperationTimeout time.Duration
}

// DecodeRequest rejects duplicate/unknown keys and operation-inappropriate
// fields. One frame contains exactly one flat JSON object.
func DecodeRequest(data []byte) (Request, error) {
	var request Request
	if len(data) == 0 || len(data) > MaxFrameBytes {
		return request, ErrFrame
	}
	fields, err := decodeFields(data)
	if err != nil {
		return request, err
	}
	if err := json.Unmarshal(data, &request); err != nil ||
		request.Version != Version || !validOperationID(request.OperationID) {
		return Request{}, ErrFrame
	}
	allowed := map[string]bool{
		"version": true, "operationID": true, "operation": true,
	}
	switch request.Operation {
	case "putChallenge":
		for _, name := range []string{"domain", "token", "thumbprint", "authorization", "expires"} {
			allowed[name] = true
		}
	case "deleteChallenge":
		allowed["domain"] = true
		allowed["token"] = true
	case "installStandalone":
		for _, name := range []string{"privateKey", "standalone", "policyDigest", "expectedSerial", "expectedTBSDigest"} {
			allowed[name] = true
		}
	case "attachRelative":
		for _, name := range []string{"relative", "expectedGeneration", "expectedSerial", "expectedTBSDigest", "expectedLandmarkID"} {
			allowed[name] = true
		}
	case "status":
	default:
		return Request{}, ErrFrame
	}
	for name := range fields {
		if !allowed[name] {
			return Request{}, ErrFrame
		}
	}
	return request, nil
}

func decodeFields(data []byte) (map[string]bool, error) {
	decoder := json.NewDecoder(bytes.NewReader(data))
	first, err := decoder.Token()
	if err != nil || first != json.Delim('{') {
		return nil, ErrFrame
	}
	fields := make(map[string]bool)
	for decoder.More() {
		token, err := decoder.Token()
		name, ok := token.(string)
		if err != nil || !ok || fields[name] {
			return nil, ErrFrame
		}
		fields[name] = true
		var value json.RawMessage
		if err := decoder.Decode(&value); err != nil {
			return nil, ErrFrame
		}
	}
	last, err := decoder.Token()
	if err != nil || last != json.Delim('}') ||
		decoder.Decode(new(any)) != io.EOF {
		return nil, ErrFrame
	}
	return fields, nil
}

func validOperationID(value string) bool {
	decoded, err := base64.RawURLEncoding.DecodeString(value)
	return err == nil && len(decoded) == 16 &&
		base64.RawURLEncoding.EncodeToString(decoded) == value
}

// Handle performs one local operation. Error codes reveal no key or proof.
func (h Handler) Handle(ctx context.Context, request Request) Response {
	response := Response{
		Version: Version, OperationID: request.OperationID,
		Code: "invalid",
	}
	if ctx == nil || ctx.Err() != nil {
		response.Code = "unavailable"
		return response
	}
	switch request.Operation {
	case "putChallenge":
		if h.Challenges == nil {
			response.Code = "unavailable"
			return response
		}
		expires, err := time.Parse(time.RFC3339, request.Expires)
		if err != nil || h.Challenges.Put(request.Domain, request.Token,
			request.Thumbprint, request.Authorization, expires) != nil {
			return response
		}
		response.Code = "ok"
	case "deleteChallenge":
		if h.Challenges == nil {
			response.Code = "unavailable"
			return response
		}
		if h.Challenges.Delete(request.Domain, request.Token) != nil {
			return response
		}
		response.Code = "ok"
	case "installStandalone", "attachRelative", "status":
		if h.Installer == nil {
			response.Code = "unavailable"
			return response
		}
		var result Response
		var err error
		switch request.Operation {
		case "installStandalone":
			result, err = h.Installer.InstallStandalone(ctx, request)
		case "attachRelative":
			result, err = h.Installer.AttachRelative(ctx, request)
		case "status":
			result, err = h.Installer.Status(ctx)
		}
		if err != nil {
			if errors.Is(err, ErrUnavailable) {
				response.Code = "unavailable"
			} else {
				response.Code = "rejected"
			}
			return response
		}
		result.Version = Version
		result.OperationID = request.OperationID
		if result.Code == "" {
			result.Code = "ok"
		}
		return result
	}
	return response
}

// ReadFrame reads one bounded length-prefixed payload.
func ReadFrame(reader io.Reader) ([]byte, error) {
	var header [4]byte
	if _, err := io.ReadFull(reader, header[:]); err != nil {
		return nil, ErrFrame
	}
	length := binary.BigEndian.Uint32(header[:])
	if length == 0 || length > MaxFrameBytes {
		return nil, ErrFrame
	}
	data := make([]byte, int(length))
	if _, err := io.ReadFull(reader, data); err != nil {
		clear(data)
		return nil, ErrFrame
	}
	return data, nil
}

// WriteFrame writes one bounded payload. It handles short writes and leaves
// connection closure to the caller.
func WriteFrame(writer io.Writer, data []byte) error {
	if len(data) == 0 || len(data) > MaxFrameBytes {
		return ErrFrame
	}
	var header [4]byte
	binary.BigEndian.PutUint32(header[:], uint32(len(data)))
	for _, part := range [][]byte{header[:], data} {
		for len(part) != 0 {
			count, err := writer.Write(part)
			if err != nil || count <= 0 || count > len(part) {
				return fmt.Errorf("write control frame: %w", io.ErrShortWrite)
			}
			part = part[count:]
		}
	}
	return nil
}
