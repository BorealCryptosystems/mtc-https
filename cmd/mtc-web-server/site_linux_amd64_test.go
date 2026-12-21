// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"strconv"
	"testing"
)

func TestHTTPSOptions(t *testing.T) {
	args := subscriberArgs()
	config, err := parseOptions(args)
	if err != nil || config.maxHTTPSConnections != 64 {
		t.Fatal("unexpected compatibility default", err)
	}
	for _, value := range []int{1, 127, 256} {
		config, err := parseOptions(append(args, "--max-https-connections", strconv.Itoa(value)))
		if err != nil || config.maxHTTPSConnections != value {
			t.Fatal("limit not applied", value, err)
		}
	}
	for _, value := range []string{"", "-1", "0", "257", "999999999999999999999", "x"} {
		if _, err := parseOptions(append(args, "--max-https-connections="+value)); err == nil {
			t.Fatal("invalid cap accepted", value)
		}
	}
	if _, err := parseOptions(append(args, "--site-dir=/site")); err == nil {
		t.Fatal("ambiguous publication source")
	}
	for i := range args {
		if args[i] == "--page-file" {
			args[i] = "--site-dir"
			args[i+1] = "/site"
		}
	}
	if cfg, err := parseOptions(args); err != nil || cfg.siteDir != "/site" {
		t.Fatal("directory mode rejected", err)
	}
}

func TestRootSeparation(t *testing.T) {
	for _, dir := range []string{"/var", "/var/private", "/var/private/sub", "/var/run", "/var/credentials"} {
		config := options{
			siteDir:          dir,
			credentialState:  "/var/credentials",
			credentialAnchor: "/var/anchor/state",
			trustConfig:      "/var/private/trust",
			trustAnchor:      "/var/high/water",
			controlSocket:    "/var/run/socket",
		}
		if _, _, err := openSite(config); err == nil || err.Error() != "site directory overlaps private state" {
			t.Fatalf("wrong overlap result for %s: %v", dir, err)
		}
	}
}
