// Copyright Nixort & Itan Winter <https://github.com/Nixort/EasyPN> 2026.
//
// License: MIT
// You can find the license file in the project root.
//
// EasyPN — version 0.1.0
// The code was written for EasyPN.
// 9 july 2026

// Package tunnel moves packets between TUN devices and framed streams.
//
// The package owns the hot path: reading packets from a device, cloning them
// into reusable buffers, writing framed packets to the network, and writing
// received frames back into TUN. It keeps packet lifetime explicit through
// Packet.Release so pooled buffers are zeroed and returned safely.
package tunnel

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"

	"easypn/internal/protocol"
)

// Logf is the minimal logging callback used by packet pumps. Keeping it small
// avoids tying the hot path to a concrete logger implementation.
type Logf func(format string, args ...any)

// Packet owns one packet buffer borrowed from a PacketPool. The receiver must
// call Release exactly once after the frame is written or dropped.
type Packet struct {
	Bytes []byte
	pool  *PacketPool
}

// Release zeroes and returns the packet buffer to its pool when it was pooled.
// Packets allocated outside the pool are left for the garbage collector.
func (p Packet) Release() {
	if p.pool != nil {
		p.pool.Put(p.Bytes)
	}
}

// PacketPool reuses fixed-size packet buffers to reduce allocations on the TUN
// read path. Buffers are wiped before reuse to avoid retaining old packet data.
type PacketPool struct {
	mtu  int
	pool sync.Pool
}

// NewPacketPool creates a pool sized to the normalized MTU.
func NewPacketPool(mtu int) *PacketPool {
	mtu = protocol.NormalizeMaxPacket(mtu)
	p := &PacketPool{mtu: mtu}
	p.pool.New = func() any { return make([]byte, mtu) }
	return p
}

// Clone copies a packet out of the temporary TUN read buffer into owned storage.
// The copy lets the TUN reader immediately reuse and clear its scratch buffer.
func (p *PacketPool) Clone(src []byte) Packet {
	buf := p.get(len(src))
	copy(buf, src)
	return Packet{Bytes: buf[:len(src)], pool: p}
}

// get returns a buffer that can hold size bytes. Oversized packets are allocated
// outside the pool because returning variable capacities would weaken wiping.
func (p *PacketPool) get(size int) []byte {
	if size > p.mtu {
		return make([]byte, size)
	}
	buf := p.pool.Get().([]byte)
	if cap(buf) < size {
		return make([]byte, size)
	}
	return buf[:size]
}

// Put clears the entire MTU-sized backing array before reuse. This prevents a
// shorter later packet from exposing bytes left by a previous longer packet.
func (p *PacketPool) Put(buf []byte) {
	if cap(buf) != p.mtu {
		return
	}
	full := buf[:p.mtu:p.mtu]
	clear(full)
	p.pool.Put(full)
}

// ReadDevice is a convenience wrapper that sends packets into a bounded channel.
// If the channel is full, the packet is dropped and released.
func ReadDevice(ctx context.Context, dev io.Reader, mtu int, out chan<- Packet, logf Logf) {
	ReadDeviceFunc(ctx, dev, mtu, func(pkt Packet) bool {
		select {
		case out <- pkt:
			return true
		default:
			return false
		}
	}, logf)
}

// ReadDeviceFunc continuously reads raw packets from TUN and hands them to send.
// The send callback decides whether a stream is available; failed sends are
// treated as drops and never leak pooled buffers.
func ReadDeviceFunc(ctx context.Context, dev io.Reader, mtu int, send func(Packet) bool, logf Logf) {
	mtu = protocol.NormalizeMaxPacket(mtu)
	pool := NewPacketPool(mtu)
	buf := make([]byte, mtu)
	for ctx.Err() == nil {
		n, err := dev.Read(buf)
		if err != nil {
			if ctx.Err() == nil && logf != nil {
				logf("TUN read failed: %v", err)
			}
			return
		}
		if n == 0 {
			continue
		}
		pkt := pool.Clone(buf[:n])
		clear(buf[:n])
		if !send(pkt) {
			pkt.Release()
			if logf != nil {
				logf("dropping packet: no active stream or queue full")
			}
		}
	}
}

// WriteFrames consumes Packet values and serializes them to a stream. Each packet
// is released after its frame write attempt, even when the write fails.
func WriteFrames(ctx context.Context, w io.Writer, mtu int, packets <-chan Packet, flush func() error) error {
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case pkt, ok := <-packets:
			if !ok {
				return io.EOF
			}
			err := protocol.WriteFrame(w, pkt.Bytes, mtu)
			pkt.Release()
			if err != nil {
				return err
			}
			if flush != nil {
				if err := flush(); err != nil {
					return err
				}
			}
		}
	}
}

// ReadFrames decodes stream frames and writes raw packets to TUN. It reuses one
// read buffer and performs full writes so partial TUN writes cannot truncate a
// packet silently.
func ReadFrames(ctx context.Context, r io.Reader, mtu int, dst io.Writer) error {
	mtu = protocol.NormalizeMaxPacket(mtu)
	fr := protocol.NewReader(mtu)
	buf := make([]byte, mtu)
	for ctx.Err() == nil {
		pkt, err := fr.ReadInto(r, buf)
		if err != nil {
			return err
		}
		if err := writeFull(dst, pkt); err != nil {
			return fmt.Errorf("TUN write: %w", err)
		}
	}
	return ctx.Err()
}

// writeFull mirrors protocol.writeFull for TUN writers. It also rejects invalid
// writers that report writing more bytes than were provided.
func writeFull(w io.Writer, p []byte) error {
	for len(p) > 0 {
		n, err := w.Write(p)
		if err != nil {
			return err
		}
		if n <= 0 {
			return io.ErrShortWrite
		}
		if n > len(p) {
			return fmt.Errorf("invalid writer: wrote %d bytes from %d-byte buffer", n, len(p))
		}
		p = p[n:]
	}
	return nil
}

// IsNormalClose classifies expected stream shutdown errors so handlers log only
// abnormal disconnects as warnings.
func IsNormalClose(err error) bool {
	return err == nil ||
		errors.Is(err, io.EOF) ||
		errors.Is(err, context.Canceled) ||
		errors.Is(err, http.ErrAbortHandler) ||
		strings.Contains(err.Error(), "client disconnected") ||
		strings.Contains(err.Error(), "use of closed network connection")
}
