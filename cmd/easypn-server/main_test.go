// Copyright Nixort & Itan Winter <https://github.com/Nixort/EasyPN> 2026.
//
// License: MIT
// You can find the license file in the project root.
//
// EasyPN — version 0.1.0
// The code was written for EasyPN.
// 9 july 2026

//go:build linux

// Package main tests the server-side security and session invariants.
//
// These tests protect behavior that is easy to regress during refactors:
// full-duplex handling, strict bearer authorization, PSK length checks, IPv6
// MTU validation, and draining of queued packets on disconnect.
package main

import (
	"net/http/httptest"
	"testing"

	"easypn/internal/tunnel"
)

// TestEnableFullDuplexAllowsHTTP2UnsupportedController protects the HTTP/2 path,
// where Go may report ResponseController full-duplex support as unavailable even
// though HTTP/2 streams are already duplex.
func TestEnableFullDuplexAllowsHTTP2UnsupportedController(t *testing.T) {
	req := httptest.NewRequest("POST", "/api/v1/stream", nil)
	req.ProtoMajor = 2
	req.ProtoMinor = 0

	if err := enableFullDuplex(httptest.NewRecorder(), req); err != nil {
		t.Fatalf("HTTP/2 full-duplex should be allowed when ResponseController reports unsupported: %v", err)
	}
}

// validServerConfig returns a known-good server config for validation tests.
func validServerConfig() config {
	return config{
		TunName:    "eps0",
		TunAddr:    "10.0.0.1/24",
		TunAddr6:   "fd00:4550::1/64",
		MTU:        1400,
		QueueSize:  512,
		PSK:        "0123456789abcdef0123456789abcdef",
		ListenAddr: ":8443",
		CertFile:   "server.crt",
		KeyFile:    "server.key",
	}
}

// TestServerRejectsWeakPSK ensures the server never accepts short shared keys.
func TestServerRejectsWeakPSK(t *testing.T) {
	cfg := validServerConfig()
	cfg.PSK = "short"
	if err := cfg.Validate(); err == nil {
		t.Fatal("weak PSK was accepted")
	}
}

// TestServerRejectsIPv6MTUBelowMinimum protects IPv6 packet correctness.
func TestServerRejectsIPv6MTUBelowMinimum(t *testing.T) {
	cfg := validServerConfig()
	cfg.MTU = 1279
	if err := cfg.Validate(); err == nil {
		t.Fatal("IPv6 MTU below 1280 was accepted")
	}
}

// TestAuthorizedRequiresExactBearerValue verifies that only the exact Bearer token
// form is accepted by the stream handler.
func TestAuthorizedRequiresExactBearerValue(t *testing.T) {
	psk := "0123456789abcdef0123456789abcdef"
	if !authorized("Bearer "+psk, psk) {
		t.Fatal("valid bearer token was rejected")
	}
	if authorized("Bearer "+psk+"x", psk) {
		t.Fatal("bearer token with extra suffix was accepted")
	}
	if authorized(psk, psk) {
		t.Fatal("bare PSK was accepted without Bearer prefix")
	}
}

// TestSessionManagerDetachClosesAndRejectsSends ensures disconnect cleanup closes
// the active queue, drains packets, and rejects late sends.
func TestSessionManagerDetachClosesAndRejectsSends(t *testing.T) {
	var mgr sessionManager
	down, release, ok := mgr.attach(1)
	if !ok {
		t.Fatal("attach failed")
	}
	if !mgr.send(tunnel.Packet{Bytes: []byte("packet")}) {
		t.Fatal("send to active session failed")
	}
	release()
	if _, ok := <-down; ok {
		t.Fatal("session channel should be closed and drained after detach")
	}
	if mgr.send(tunnel.Packet{Bytes: []byte("late")}) {
		t.Fatal("send after detach succeeded")
	}
}
