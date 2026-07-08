// Copyright Nixort & Itan Winter <https://github.com/Nixort/EasyPN> 2026.
//
// License: MIT
// You can find the license file in the project root.
//
// EasyPN — version 0.1.0
// The code was written for EasyPN.
// 9 july 2026

// Package protocol implements the EasyPN wire framing.
//
// The protocol is intentionally tiny: every packet is encoded as a two-byte
// big-endian length followed by the raw TUN packet bytes. TLS, mTLS, PSK, and
// HTTP streaming provide transport security and authentication outside this
// package, keeping packet framing deterministic and simple to test.
package protocol

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

// DefaultMTU is the conservative tunnel MTU used when no valid override is
// provided. MaxPacketSize is bound by the two-byte frame length field.
const (
	DefaultMTU    = 1400
	MaxPacketSize = 65535
)

// Packet-size errors are exported so callers and tests can distinguish invalid
// input from transport failures.
var (
	ErrEmptyPacket    = errors.New("empty packet")
	ErrPacketTooLarge = errors.New("packet too large")
)

// Reader decodes length-prefixed packets from a stream. It stores a reusable
// two-byte header buffer so repeated reads do not allocate for the header.
type Reader struct {
	MaxPacket int
	header    [2]byte
}

// NewReader returns a frame reader with a normalized maximum packet size.
func NewReader(maxPacket int) *Reader {
	return &Reader{MaxPacket: NormalizeMaxPacket(maxPacket)}
}

// NormalizeMaxPacket clamps invalid caller input to the default MTU. Validation
// still happens at command boundaries; this protects lower-level helpers too.
func NormalizeMaxPacket(maxPacket int) int {
	if maxPacket <= 0 || maxPacket > MaxPacketSize {
		return DefaultMTU
	}
	return maxPacket
}

// Read allocates a packet buffer and fills it with one frame. Hot paths should
// prefer ReadInto to reuse memory.
func (r *Reader) Read(src io.Reader) ([]byte, error) {
	packet := make([]byte, r.MaxPacket)
	return r.ReadInto(src, packet)
}

// ReadInto reads one complete frame into caller-owned storage. It returns a
// slice view containing exactly the packet bytes.
func (r *Reader) ReadInto(src io.Reader, packet []byte) ([]byte, error) {
	n, err := r.readSize(src)
	if err != nil {
		return nil, err
	}
	if len(packet) < n {
		return nil, fmt.Errorf("packet buffer too small: %d < %d", len(packet), n)
	}
	if _, err := io.ReadFull(src, packet[:n]); err != nil {
		return nil, err
	}
	return packet[:n], nil
}

// readSize reads and validates the two-byte big-endian packet length.
func (r *Reader) readSize(src io.Reader) (int, error) {
	if _, err := io.ReadFull(src, r.header[:]); err != nil {
		return 0, err
	}

	n := int(binary.BigEndian.Uint16(r.header[:]))
	if err := CheckPacketSize(n, r.MaxPacket); err != nil {
		return 0, err
	}
	return n, nil
}

// WriteFrame writes one packet as length prefix plus payload. It uses full-write
// semantics because network and pipe writers may legally accept partial buffers.
func WriteFrame(dst io.Writer, packet []byte, maxPacket int) error {
	if err := CheckPacketSize(len(packet), maxPacket); err != nil {
		return err
	}

	var header [2]byte
	binary.BigEndian.PutUint16(header[:], uint16(len(packet)))
	if err := writeFull(dst, header[:]); err != nil {
		return err
	}
	return writeFull(dst, packet)
}

// CheckPacketSize enforces non-empty packets and the configured MTU boundary.
func CheckPacketSize(size, maxPacket int) error {
	maxPacket = NormalizeMaxPacket(maxPacket)
	if size == 0 {
		return ErrEmptyPacket
	}
	if size > maxPacket || size > MaxPacketSize {
		return fmt.Errorf("%w: %d > %d", ErrPacketTooLarge, size, maxPacket)
	}
	return nil
}

// writeFull keeps writing until all bytes are accepted or the writer fails. A
// zero-byte successful write is treated as io.ErrShortWrite to avoid spinning.
func writeFull(w io.Writer, p []byte) error {
	for len(p) > 0 {
		n, err := w.Write(p)
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
		p = p[n:]
	}
	return nil
}
