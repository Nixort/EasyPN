// Copyright Nixort & Itan Winter <https://github.com/Nixort/EasyPN> 2026.
//
// License: MIT
// You can find the license file in the project root.
//
// EasyPN — version 0.1.0
// The code was written for EasyPN.
// 9 july 2026

// Package tunnel tests packet-pump correctness.
//
// These tests focus on bugs that can corrupt data silently: partial writes to
// a TUN-like writer and stale bytes left in pooled packet buffers.
package tunnel

import (
	"bytes"
	"context"
	"io"
	"testing"

	"easypn/internal/protocol"
)

// shortWriter simulates an io.Writer that accepts only a small prefix of each
// write call, forcing ReadFrames to exercise its full-write loop.
type shortWriter struct {
	buf bytes.Buffer
	n   int
}

// Write intentionally accepts only a small prefix to simulate legal partial
// writes from an io.Writer.
func (w *shortWriter) Write(p []byte) (int, error) {
	if len(p) > w.n {
		p = p[:w.n]
	}
	return w.buf.Write(p)
}

// TestReadFramesHandlesPartialWrites protects against silent packet truncation
// when the destination writer accepts only part of a packet.
func TestReadFramesHandlesPartialWrites(t *testing.T) {
	var src bytes.Buffer
	packet := []byte("hello over tun")
	if err := protocol.WriteFrame(&src, packet, 1400); err != nil {
		t.Fatal(err)
	}

	dst := &shortWriter{n: 3}
	err := ReadFrames(context.Background(), &src, 1400, dst)
	if err != io.EOF {
		t.Fatalf("got %v, want EOF after one frame", err)
	}
	if got := dst.buf.Bytes(); !bytes.Equal(got, packet) {
		t.Fatalf("partial writer lost data: got %q want %q", got, packet)
	}
}

// TestPacketPoolClearsFullBackingBuffer ensures stale packet bytes are wiped
// before a buffer is reused for a shorter packet.
func TestPacketPoolClearsFullBackingBuffer(t *testing.T) {
	pool := NewPacketPool(16)
	pkt := pool.Clone([]byte("secret012345678"))
	if len(pkt.Bytes) != 15 {
		t.Fatalf("unexpected packet length: %d", len(pkt.Bytes))
	}
	pkt.Release()

	pkt2 := pool.Clone([]byte("x"))
	defer pkt2.Release()
	full := pkt2.Bytes[:cap(pkt2.Bytes)]
	for i, b := range full[1:] {
		if b != 0 {
			t.Fatalf("buffer byte %d was not cleared: %q", i+1, full)
		}
	}
}
