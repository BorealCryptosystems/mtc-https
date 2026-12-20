// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

// Package snirouter relays opaque TLS sessions to fixed loopback services.
package snirouter

import (
	"errors"
	"flag"
	"io"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/BorealCryptosystems/mtc-https/internal/dnsname"
)

const (
	publicPort        = 443
	maxConnections    = 256
	maxHelloTime      = 30 * time.Second
	maxDialTime       = 10 * time.Second
	maxConnectionTime = time.Hour
)

var errConfig = errors.New("sni-router requires a numeric listener on port 443, four distinct DNS,loopback:port routes and bounded connection limits")

type config struct {
	listen    netip.AddrPort
	routes    map[string]netip.AddrPort
	capacity  int
	helloTime time.Duration
	dialTime  time.Duration
	lifetime  time.Duration
}

func parse(args []string) (config, error) {
	flags := flag.NewFlagSet("sni-router", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	values := make(map[string]string)
	roles := []string{"site", "acme", "ldp", "mirror"}
	options := []string{"listen", "max-connections", "hello-timeout", "dial-timeout", "connection-timeout"}
	for _, name := range append(options, roles...) {
		flags.Func(name, "", func(value string) error {
			if value == "" || values[name] != "" {
				return errConfig
			}
			values[name] = value
			return nil
		})
	}
	if flags.Parse(args) != nil || flags.NArg() != 0 {
		return config{}, errConfig
	}
	listen, err := netip.ParseAddrPort(values["listen"])
	if err != nil || listen.Port() != publicPort || listen.Addr().IsMulticast() ||
		listen.Addr().Zone() != "" || listen.Addr().Is4In6() {
		return config{}, errConfig
	}
	routes := make(map[string]netip.AddrPort, len(roles))
	used := make(map[netip.AddrPort]bool)
	for _, role := range roles {
		name, raw, ok := strings.Cut(values[role], ",")
		dst, err := netip.ParseAddrPort(raw)
		if !ok || !dnsname.Valid(name) || routes[name].IsValid() || err != nil ||
			dst.Addr().Zone() != "" || dst.Addr().Is4In6() || !dst.Addr().IsLoopback() ||
			dst.Port() < 1024 || used[dst] {
			return config{}, errConfig
		}
		used[dst] = true
		routes[name] = dst
	}
	n, err := strconv.Atoi(values["max-connections"])
	if err != nil || n < 1 || n > maxConnections {
		return config{}, errConfig
	}
	hello, err := time.ParseDuration(values["hello-timeout"])
	if err != nil || hello <= 0 || hello > maxHelloTime {
		return config{}, errConfig
	}
	dial, err := time.ParseDuration(values["dial-timeout"])
	if err != nil || dial <= 0 || dial > maxDialTime {
		return config{}, errConfig
	}
	lifetime, err := time.ParseDuration(values["connection-timeout"])
	if err != nil || lifetime < hello+dial || lifetime > maxConnectionTime {
		return config{}, errConfig
	}
	return config{
		listen:    listen,
		routes:    routes,
		capacity:  n,
		helloTime: hello,
		dialTime:  dial,
		lifetime:  lifetime,
	}, nil
}
