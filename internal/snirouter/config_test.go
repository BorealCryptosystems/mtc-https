// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package snirouter

import (
	"errors"
	"testing"
)

func arguments() []string {
	return []string{
		"--listen=0.0.0.0:443",
		"--site=site.example.test,127.0.0.1:9447",
		"--acme=acme.example.test,127.0.0.1:8443",
		"--ldp=ldp.example.test,127.0.0.1:8444",
		"--mirror=mirror.example.test,[::1]:8445",
		"--max-connections=128",
		"--hello-timeout=10s",
		"--dial-timeout=3s",
		"--connection-timeout=2m",
	}
}

func TestConfiguration(t *testing.T) {
	args := arguments()
	cfg, err := parse(args)
	if err != nil || len(cfg.routes) != 4 || cfg.routes["ldp.example.test"].String() != "127.0.0.1:8444" ||
		cfg.routes["mirror.example.test"].String() != "[::1]:8445" {
		t.Fatalf("unexpected routing: %v", err)
	}
	for i, arg := range args {
		if _, err = parse(append(arguments()[:i], args[i+1:]...)); !errors.Is(err, errConfig) {
			t.Errorf("missing argument %q accepted", arg)
		}
		if _, err = parse(append(arguments(), arg)); !errors.Is(err, errConfig) {
			t.Errorf("duplicate argument %q accepted", arg)
		}
	}
	for _, tc := range []struct {
		index int
		flag  string
	}{
		{0, "--listen=127.0.0.1:80"},
		{0, "--listen=:443"},
		{0, "--listen=external.example.test:443"},
		{1, "--site=*.example.test,127.0.0.1:9447"},
		{1, "--site=site.example.test.,127.0.0.1:9447"},
		{1, "--site=ſite.example.test,127.0.0.1:9447"},
		{1, "--site=site.example.test,127.0.0.1:8443"},
		{1, "--site=acme.example.test,127.0.0.1:9447"},
		{1, "--site=127.0.0.1,127.0.0.1:9447"},
		{1, "--site=site.example.test,127.0.0.1:443"},
		{1, "--site=site.example.test,127.0.0.1:80"},
		{1, "--site=site.example.test,127.0.0.1:0"},
		{1, "--site=site.example.test,0.0.0.0:9447"},
		{1, "--site=site.example.test,localhost:9447"},
		{1, "--site=site.example.test,192.0.2.1:9447"},
		{1, "--site=site.example.test,[::ffff:127.0.0.1]:9447"},
		{1, "--site=site.example.test,[::1%lo]:9447"},
		{1, "--site=site.example.test,[2001:db8::1]:9447"},
		{5, "--max-connections=0"},
		{5, "--max-connections=257"},
		{6, "--hello-timeout=0s"},
		{6, "--hello-timeout=31s"},
		{7, "--dial-timeout=11s"},
		{8, "--connection-timeout=1s"},
		{8, "--connection-timeout=61m"},
	} {
		invalid := arguments()
		invalid[tc.index] = tc.flag
		if _, err = parse(invalid); !errors.Is(err, errConfig) {
			t.Errorf("accepted %q", tc.flag)
		}
	}
}
