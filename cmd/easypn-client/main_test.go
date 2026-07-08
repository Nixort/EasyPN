// Copyright Nixort & Itan Winter <https://github.com/Nixort/EasyPN> 2026.
//
// License: MIT
// You can find the license file in the project root.
//
// EasyPN — version 0.1.0
// The code was written for EasyPN.
// 9 july 2026

//go:build linux

// Package main tests the client-side startup invariants.
//
// These tests intentionally focus on safety defaults: weak secrets must fail,
// IPv6 must keep its required minimum MTU, and proxy use must stay explicit.
package main

import (
	"testing"

	"easypn/internal/protocol"
)

// validClientConfig returns a baseline configuration that should pass validation.
// Individual tests mutate one field to prove the validator rejects it.
func validClientConfig() config {
	return config{
		TunName:   "epc0",
		TunAddr:   "10.0.0.2/24",
		TunAddr6:  "fd00:4550::2/64",
		ServerURL: "https://vpn.example.com/api/v1/stream",
		PSK:       "0123456789abcdef0123456789abcdef",
		MTU:       protocol.DefaultMTU,
		QueueSize: 512,
	}
}

// TestClientRejectsWeakPSK prevents accidental downgrade from mandatory strong
// shared secrets to warning-only behavior.
func TestClientRejectsWeakPSK(t *testing.T) {
	cfg := validClientConfig()
	cfg.PSK = "short"
	if err := cfg.Validate(); err == nil {
		t.Fatal("weak PSK was accepted")
	}
}

// TestClientRejectsIPv6MTUBelowMinimum protects the IPv6 minimum MTU invariant.
func TestClientRejectsIPv6MTUBelowMinimum(t *testing.T) {
	cfg := validClientConfig()
	cfg.MTU = 1279
	if err := cfg.Validate(); err == nil {
		t.Fatal("IPv6 MTU below 1280 was accepted")
	}
}

// TestClientDoesNotUseProxyFromEnvironmentByDefault keeps proxy usage explicit.
func TestClientDoesNotUseProxyFromEnvironmentByDefault(t *testing.T) {
	cfg := validClientConfig()
	tr, err := newTransport(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if tr.Proxy != nil {
		t.Fatal("proxy should be disabled by default")
	}
}

// TestClientProxyFromEnvironmentIsExplicit verifies that operators can still opt
// into proxy behavior when they intentionally need it.
func TestClientProxyFromEnvironmentIsExplicit(t *testing.T) {
	cfg := validClientConfig()
	cfg.ProxyFromEnv = true
	tr, err := newTransport(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if tr.Proxy == nil {
		t.Fatal("proxy should be enabled when requested")
	}
}
