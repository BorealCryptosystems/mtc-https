// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

// Package dnsname validates host names shared by HTTP-01 and TLS routing.
package dnsname

import (
	"net"
	"strings"
)

// Valid accepts canonical lowercase ASCII DNS names without a trailing dot.
func Valid(domain string) bool {
	if len(domain) < 3 || len(domain) > 253 ||
		strings.ToLower(domain) != domain || net.ParseIP(domain) != nil {
		return false
	}
	labels := strings.Split(domain, ".")
	if len(labels) < 2 {
		return false
	}
	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 ||
			!isAlnum(label[0]) || !isAlnum(label[len(label)-1]) {
			return false
		}
		for index := 1; index < len(label)-1; index++ {
			if !isAlnum(label[index]) && label[index] != '-' {
				return false
			}
		}
	}
	return true
}

func isAlnum(value byte) bool {
	return value >= 'a' && value <= 'z' ||
		value >= '0' && value <= '9'
}
