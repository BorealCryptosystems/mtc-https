// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"errors"
	"path/filepath"
	"strings"

	"github.com/BorealCryptosystems/mtc-https/internal/demohttps"
)

// A document root must never publish the socket, credentials, trust state
// or their temporary and recovery files.
func openSite(config options) (*demohttps.Site, func(), error) {
	if config.siteDir == "" {
		page, err := readPage(config.pageFile)
		if err != nil {
			return nil, nil, err
		}
		site, err := demohttps.NewPage(page)
		return site, func() {}, err
	}
	for _, private := range []string{
		config.credentialState,
		filepath.Dir(config.credentialAnchor),
		filepath.Dir(config.trustConfig),
		filepath.Dir(config.trustAnchor),
		filepath.Dir(config.controlSocket),
	} {
		if containsPath(config.siteDir, private) || containsPath(private, config.siteDir) {
			return nil, nil, errors.New("site directory overlaps private state")
		}
	}
	return demohttps.OpenDirectory(config.siteDir)
}

func containsPath(parent, child string) bool {
	relative, err := filepath.Rel(parent, child)
	return err != nil || (relative != ".." && !strings.HasPrefix(relative, "../"))
}
