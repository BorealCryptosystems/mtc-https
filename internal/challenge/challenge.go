// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

// Package challenge serves only the active ACME HTTP-01 authorizations for
// one explicitly configured DNS name.
package challenge

import (
	"encoding/base64"
	"errors"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/BorealCryptosystems/mtc-https/internal/dnsname"
)

const (
	pathPrefix       = "/.well-known/acme-challenge/"
	maxPending       = 16
	maxTokenLength   = 128
	maxAuthorization = 1024
	maxLifetime      = 10 * time.Minute
)

var ErrInvalid = errors.New("invalid ACME HTTP-01 authorization")
var ErrCapacity = errors.New("too many pending ACME HTTP-01 authorizations")

type record struct {
	authorization string
	expires       time.Time
}

// Store holds volatile authorizations. Restart discards them; the ACME client
// must republish a pending token before it asks the CA to validate it.
type Store struct {
	domain  string
	now     func() time.Time
	mu      sync.RWMutex
	records map[string]record
}

// New confines the HTTP endpoint to one DNS name. The caller owns the
// listener, its timeouts and shutdown.
func New(domain string) (*Store, error) {
	if !dnsname.Valid(domain) {
		return nil, ErrInvalid
	}
	return &Store{
		domain:  domain,
		now:     time.Now,
		records: make(map[string]record),
	}, nil
}

// Put publishes a bounded token and its exact RFC 8555 key authorization.
// The thumbprint is the account JWK SHA-256 thumbprint, supplied by the
// authenticated local ACME client. It is never printed in logs.
func (s *Store) Put(domain, token, thumbprint, authorization string,
	expires time.Time,
) error {
	if s == nil {
		return ErrInvalid
	}
	now := s.now()
	if domain != s.domain || !validBase64URL(token, maxTokenLength) ||
		!validThumbprint(thumbprint) ||
		len(authorization) > maxAuthorization ||
		authorization != token+"."+thumbprint ||
		!expires.After(now) || expires.After(now.Add(maxLifetime)) {
		return ErrInvalid
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for key, item := range s.records {
		if !item.expires.After(now) {
			delete(s.records, key)
		}
	}
	if _, exists := s.records[token]; !exists && len(s.records) >= maxPending {
		return ErrCapacity
	}
	s.records[token] = record{authorization: authorization, expires: expires}
	return nil
}

// Delete removes a token. Repeating the deletion is safe.
func (s *Store) Delete(domain, token string) error {
	if s == nil || domain != s.domain || !validBase64URL(token, maxTokenLength) {
		return ErrInvalid
	}
	s.mu.Lock()
	delete(s.records, token)
	s.mu.Unlock()
	return nil
}

// ServeHTTP answers only exact GET or HEAD requests for active tokens.
func (s *Store) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if s == nil || r == nil || !sameHost(r.Host, s.domain) {
		http.Error(w, "incorrect host", http.StatusMisdirectedRequest)
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if r.URL == nil || r.URL.RawQuery != "" || r.URL.ForceQuery ||
		!strings.HasPrefix(r.URL.Path, pathPrefix) ||
		r.URL.EscapedPath() != r.URL.Path {
		http.NotFound(w, r)
		return
	}
	token := strings.TrimPrefix(r.URL.Path, pathPrefix)
	if !validBase64URL(token, maxTokenLength) {
		http.NotFound(w, r)
		return
	}
	s.mu.RLock()
	item, exists := s.records[token]
	s.mu.RUnlock()
	if !exists || !item.expires.After(s.now()) {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Content-Length", strconv.Itoa(len(item.authorization)))
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodGet {
		if _, err := w.Write([]byte(item.authorization)); err != nil {
			return
		}
	}
}

func validBase64URL(value string, maximum int) bool {
	if len(value) < 22 || len(value) > maximum || strings.Contains(value, "=") {
		return false
	}
	decoded, err := base64.RawURLEncoding.DecodeString(value)
	return err == nil && len(decoded) >= 16 &&
		base64.RawURLEncoding.EncodeToString(decoded) == value
}

func validThumbprint(value string) bool {
	if len(value) != 43 {
		return false
	}
	decoded, err := base64.RawURLEncoding.DecodeString(value)
	return err == nil && len(decoded) == 32 &&
		base64.RawURLEncoding.EncodeToString(decoded) == value
}

func sameHost(host, domain string) bool {
	// The configured domain is ASCII. Unicode case folding can equate a
	// different HTTP authority with it (for example, long s with ASCII s).
	for index := 0; index < len(host); index++ {
		if host[index] >= 0x80 {
			return false
		}
	}
	if name, port, err := net.SplitHostPort(host); err == nil {
		if port != "80" {
			return false
		}
		host = name
	}
	return strings.EqualFold(host, domain)
}
