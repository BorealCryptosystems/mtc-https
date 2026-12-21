// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package demohttps

import (
	"bytes"
	"errors"
	"log"
	"net/http"
	"strconv"
)

const pagePolicy = "default-src 'none'; base-uri 'none'"

// Site is immutable and shared by successive TLS configurations.
type Site struct {
	singlePage bool
	serve      http.HandlerFunc
}

func (s *Site) Ready() bool {
	return s != nil && s.serve != nil
}

// NewPage preserves the original single-page mode. The caller retains the input.
func NewPage(html []byte) (*Site, error) {
	if len(html) == 0 || len(html) > 1<<20 {
		return nil, errors.New("invalid page size")
	}
	page := bytes.Clone(html)
	return &Site{singlePage: true, serve: func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Content-Length", strconv.Itoa(len(page)))
		if r.Method == http.MethodGet {
			if _, err := w.Write(page); err != nil {
				log.Print("MTC site response write failed")
			}
		} else {
			w.WriteHeader(http.StatusOK)
		}
	}}, nil
}

// Handler checks authority and method before any request-dependent file access.
func (s *Site) Handler(domain string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Security-Policy", pagePolicy)
		w.Header().Set("X-Content-Type-Options", "nosniff")
		host, valid := authorityHost(r.Host)
		if !valid || !sameDemoHost(host, domain) {
			http.Error(w, "incorrect host", http.StatusMisdirectedRequest)
			return
		}
		if s.singlePage && r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		s.serve(w, r)
	})
}
