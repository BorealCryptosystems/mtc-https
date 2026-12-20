// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"flag"
	"io"
	"os"
	"path/filepath"
	"syscall"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/transport"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/truststate"
	"github.com/BorealCryptosystems/mtc-https/internal/pathguard"
)

type bootstrapOptions struct {
	configPath string
	anchorPath string
	identity   string
	policyPath string
	version    uint64
	digest     string
	maxBytes   int
}

func parseBootstrap(args []string) (bootstrapOptions, error) {
	flags := flag.NewFlagSet("bootstrap-trust", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	var config bootstrapOptions
	flags.StringVar(&config.configPath, "trust-config", "", "public trust config state")
	flags.StringVar(&config.anchorPath, "trust-anchor", "", "independent public trust anchor")
	flags.StringVar(&config.identity, "trust-identity", "", "pinned CA/log state identity")
	flags.StringVar(&config.policyPath, "policy-file", "", "out-of-band public policy JSON")
	flags.Uint64Var(&config.version, "policy-version", 0, "out-of-band policy version")
	flags.StringVar(&config.digest, "policy-digest", "", "out-of-band SHA-256 hex digest")
	flags.IntVar(&config.maxBytes, "max-policy-bytes", 0, "maximum policy bytes")
	if flags.Parse(args) != nil || flags.NArg() != 0 ||
		config.identity == "" || config.version == 0 ||
		config.maxBytes <= 0 || config.maxBytes > 1<<20 ||
		config.policyPath == "" ||
		config.configPath == "" || config.anchorPath == "" {
		return bootstrapOptions{}, errors.New("incomplete public trust bootstrap configuration")
	}
	return config, nil
}

// runBootstrap accepts only a separately authenticated policy and digest. It
// never downloads an initial trust policy from its own distribution URLs.
func runBootstrap(args []string) error {
	config, err := parseBootstrap(args)
	if err != nil {
		return err
	}
	if err := checkTrustPaths(config.configPath, config.anchorPath); err != nil {
		return err
	}
	digestBytes, err := hex.DecodeString(config.digest)
	if err != nil || len(digestBytes) != sha256.Size ||
		hex.EncodeToString(digestBytes) != config.digest {
		return errors.New("invalid pinned public policy digest")
	}
	var pinned [sha256.Size]byte
	copy(pinned[:], digestBytes)
	policy, err := readSecureFile(config.policyPath, config.maxBytes)
	if err != nil {
		return err
	}
	if sha256.Sum256(policy) != pinned {
		return errors.New("public trust policy differs from pinned digest")
	}
	state, err := truststate.Open(config.configPath, config.anchorPath,
		config.identity, config.maxBytes)
	if err != nil {
		return err
	}
	defer state.Close()
	return state.Bootstrap(config.version, pinned, policy,
		transport.ValidatePublicTrustPolicyForIdentity(config.identity,
			config.version, config.maxBytes))
}

func readSecureFile(path string, maximum int) ([]byte, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path ||
		!pathguard.SafeName(filepath.Base(path)) ||
		maximum <= 0 || maximum > 1<<20 {
		return nil, errors.New("invalid trusted input path or limit")
	}
	directory := filepath.Dir(path)
	parent, err := pathguard.OpenProtectedDirectory(directory)
	if err != nil {
		return nil, errors.New("trusted input directory has an unsafe ancestor or permissions")
	}
	defer parent.Close()
	fd, err := syscall.Openat(int(parent.Fd()), filepath.Base(path),
		syscall.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	file := os.NewFile(uintptr(fd), path)
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() ||
		info.Mode().Perm()&0077 != 0 || !ownedPage(info) ||
		info.Size() <= 0 || info.Size() > int64(maximum) {
		return nil, errors.New("trusted input is not an owner-only bounded file")
	}
	data, err := io.ReadAll(io.LimitReader(file, int64(maximum)+1))
	if err != nil || len(data) == 0 || len(data) > maximum {
		return nil, errors.New("trusted input exceeds limit")
	}
	return data, nil
}
