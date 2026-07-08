// Copyright Nixort & Itan Winter <https://github.com/Nixort/EasyPN> 2026.
//
// License: MIT
// You can find the license file in the project root.
//
// EasyPN — version 0.1.0
// The code was written for EasyPN.
// 9 july 2026

// Package protocol tests the packet framing boundary.
//
// The tests cover the core safety rules: frames round-trip unchanged, empty
// packets are rejected, and packets larger than the configured MTU never enter
// the stream.
package protocol

import (
	"bytes"
	"errors"
	"io"
	"testing"
)

// TestFrameRoundTrip proves that one framed packet decodes to the original bytes.
func TestFrameRoundTrip(t *testing.T) {
	var b bytes.Buffer
	want := []byte{0x45, 0x00, 0x00, 0x54}
	if err := WriteFrame(&b, want, 1400); err != nil {
		t.Fatalf("WriteFrame: %v", err)
	}

	got, err := NewReader(1400).Read(&b)
	if err != nil {
		t.Fatalf("Read: %v", err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("got %x, want %x", got, want)
	}
}

// TestRejectEmptyPacket keeps zero-length frames out of the stream.
func TestRejectEmptyPacket(t *testing.T) {
	err := WriteFrame(io.Discard, nil, 1400)
	if !errors.Is(err, ErrEmptyPacket) {
		t.Fatalf("got %v, want ErrEmptyPacket", err)
	}
}

// TestRejectOversizedPacket enforces the configured MTU at the protocol boundary.
func TestRejectOversizedPacket(t *testing.T) {
	err := WriteFrame(io.Discard, bytes.Repeat([]byte{1}, 5), 4)
	if !errors.Is(err, ErrPacketTooLarge) {
		t.Fatalf("got %v, want ErrPacketTooLarge", err)
	}
}
