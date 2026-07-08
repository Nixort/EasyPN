// Copyright Nixort & Itan Winter <https://github.com/Nixort/EasyPN> 2026.
//
// License: MIT
// You can find the license file in the project root.
//
// EasyPN — version 0.1.0
// The code was written for EasyPN.
// 9 july 2026

//go:build linux

// Package tun opens Linux TUN devices without external Go dependencies.
//
// The implementation talks directly to /dev/net/tun and the TUNSETIFF ioctl. It
// requests IFF_NO_PI so packets read from the device are exactly the raw IP
// packets that the protocol package frames.
package tun

import (
	"fmt"
	"os"
	"syscall"
	"unsafe"
)

// Linux TUN constants used by TUNSETIFF. The ioctl number and flags are kept
// here to avoid importing an external TUN package.
const (
	cloneDevice = "/dev/net/tun"
	ifNameSize  = 16
	ifReqSize   = 40
	iffTUN      = 0x0001
	iffNoPI     = 0x1000
	tunSetIFF   = 0x400454ca
)

// Device wraps an opened TUN file descriptor and the actual interface name
// returned by the kernel.
type Device struct {
	Name string
	file *os.File
}

// Open creates or attaches to a named TUN interface. IFF_NO_PI is requested so
// reads and writes contain only raw IP packets, not Linux packet-info headers.
func Open(name string) (*Device, error) {
	if len(name) >= ifNameSize {
		return nil, fmt.Errorf("TUN name too long: %q", name)
	}

	f, err := os.OpenFile(cloneDevice, os.O_RDWR, 0)
	if err != nil {
		return nil, err
	}

	var ifr [ifReqSize]byte
	copy(ifr[:ifNameSize], name)
	nativePutUint16(ifr[ifNameSize:ifNameSize+2], iffTUN|iffNoPI)

	_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, f.Fd(), uintptr(tunSetIFF), uintptr(unsafe.Pointer(&ifr[0])))
	if errno != 0 {
		_ = f.Close()
		return nil, errno
	}

	actual := string(ifr[:ifNameSize])
	for i, b := range []byte(actual) {
		if b == 0 {
			actual = actual[:i]
			break
		}
	}
	if actual == "" {
		actual = name
	}

	return &Device{Name: actual, file: f}, nil
}

// Read reads one packet from the TUN device.
func (d *Device) Read(p []byte) (int, error) {
	return d.file.Read(p)
}

// Write injects one packet into the TUN device.
func (d *Device) Write(p []byte) (int, error) {
	return d.file.Write(p)
}

// Close releases the file descriptor; route and DNS cleanup live in netsetup.
func (d *Device) Close() error {
	return d.file.Close()
}

// nativePutUint16 writes ioctl flags in host byte order, which is what the Linux
// ifreq structure expects.
func nativePutUint16(b []byte, v uint16) {
	var x uint16 = 0x0102
	if *(*byte)(unsafe.Pointer(&x)) == 0x02 {
		b[0] = byte(v)
		b[1] = byte(v >> 8)
		return
	}
	b[0] = byte(v >> 8)
	b[1] = byte(v)
}
