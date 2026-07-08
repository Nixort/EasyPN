// Copyright Nixort & Itan Winter <https://github.com/Nixort/EasyPN> 2026.
//
// License: MIT
// You can find the license file in the project root.
//
// EasyPN — version 0.1.0
// The code was written for EasyPN.
// 9 july 2026

// Package preflight validates host requirements before EasyPN mutates state.
//
// The checks here fail early when commands, certificates, the TUN clone device,
// or CAP_NET_ADMIN are missing. That is safer than discovering the problem half
// way through route or firewall setup.
package preflight

import (
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
)

// capNetAdmin is the Linux capability bit for CAP_NET_ADMIN in /proc/self/status.
const capNetAdmin = 12

// Options describes the host features a component needs before startup can
// safely proceed.
type Options struct {
	Commands     []string
	Files        []string
	NeedTun      bool
	NeedNetAdmin bool
	PSK          string
	InsecureTLS  bool
}

// Run performs all requested preflight checks. Errors are fatal startup blockers;
// warnings describe risky but explicit operator choices such as insecure TLS.
func Run(component string, opts Options, warnf func(string, ...any)) error {
	if component == "" {
		component = "easypn"
	}
	for _, cmd := range unique(opts.Commands) {
		if cmd == "" {
			continue
		}
		if _, err := exec.LookPath(cmd); err != nil {
			return fmt.Errorf("preflight %s: command %q not found in PATH", component, cmd)
		}
	}
	for _, file := range unique(opts.Files) {
		if file == "" {
			continue
		}
		if err := readableFile(file); err != nil {
			return fmt.Errorf("preflight %s: %w", component, err)
		}
	}
	if opts.NeedTun {
		if err := usableTunDevice("/dev/net/tun"); err != nil {
			return fmt.Errorf("preflight %s: %w", component, err)
		}
	}
	if opts.NeedNetAdmin && !hasCAPNetAdmin() {
		return fmt.Errorf("preflight %s: need root or CAP_NET_ADMIN", component)
	}
	if len(opts.PSK) > 0 && len(opts.PSK) < 32 && warnf != nil {
		warnf("weak PSK: use at least 32 random characters for production")
	}
	if opts.InsecureTLS && warnf != nil {
		warnf("TLS certificate verification is disabled; use only for testing")
	}
	return nil
}

// readableFile proves that a configured certificate or key path exists, is not a
// directory, and can actually be opened by the current process.
func readableFile(path string) error {
	info, err := os.Stat(path)
	if err != nil {
		return fmt.Errorf("file %q is not accessible: %w", path, err)
	}
	if info.IsDir() {
		return fmt.Errorf("file %q is a directory", path)
	}
	f, err := os.Open(path)
	if err != nil {
		return fmt.Errorf("file %q is not readable: %w", path, err)
	}
	return f.Close()
}

// usableTunDevice checks that /dev/net/tun can be opened read/write. A mere stat
// is not enough inside containers where the node may exist without permission.
func usableTunDevice(path string) error {
	info, err := os.Stat(path)
	if err != nil {
		return fmt.Errorf("TUN device %q is not accessible: %w", path, err)
	}
	if info.IsDir() {
		return fmt.Errorf("TUN device %q is a directory", path)
	}
	f, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		return fmt.Errorf("TUN device %q is not openable read/write: %w", path, err)
	}
	return f.Close()
}

// hasCAPNetAdmin checks the effective capability set instead of trusting uid 0.
// This matters in containers where root may run without network-admin rights.
func hasCAPNetAdmin() bool {
	data, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return os.Geteuid() == 0
	}
	for _, line := range strings.Split(string(data), "\n") {
		if !strings.HasPrefix(line, "CapEff:") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			return false
		}
		caps, err := strconv.ParseUint(fields[1], 16, 64)
		if err != nil {
			return false
		}
		return caps&(1<<capNetAdmin) != 0
	}
	return os.Geteuid() == 0
}

// unique trims empty values and preserves first-seen order while removing
// duplicates. It keeps preflight errors compact and deterministic.
func unique(values []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(values))
	for _, value := range values {
		value = strings.TrimSpace(value)
		if value == "" || seen[value] {
			continue
		}
		seen[value] = true
		out = append(out, value)
	}
	return out
}
