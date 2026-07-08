// Copyright Nixort & Itan Winter <https://github.com/Nixort/EasyPN> 2026.
//
// License: MIT
// You can find the license file in the project root.
//
// EasyPN — version 0.1.0
// The code was written for EasyPN.
// 9 july 2026

// Package system wraps environment access and external command execution.
//
// Network setup uses Linux tools such as ip, sysctl, iptables, ip6tables, and
// resolvectl. This package gives every invocation a timeout and returns command
// output in errors, which makes failures diagnosable without scattering exec
// handling throughout the codebase.
package system

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"
)

// commandTimeout bounds every host command. Network tooling can hang when system
// services are wedged, and EasyPN should fail instead of blocking forever.
const commandTimeout = 15 * time.Second

// Env returns an environment value or a fallback default. Empty values are
// treated as unset so systemd env files can omit optional settings cleanly.
func Env(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

// Run executes a command and discards stdout on success. On failure, stderr and
// stdout are folded into the returned error for operator diagnostics.
func Run(name string, args ...string) error {
	_, err := run(name, args...)
	return err
}

// Output executes a command and returns its combined output as text.
func Output(name string, args ...string) (string, error) {
	out, err := run(name, args...)
	if err != nil {
		return "", err
	}
	return string(out), nil
}

// run is the shared command runner with timeout and enriched error messages.
func run(name string, args ...string) ([]byte, error) {
	cmdline := append([]string{name}, args...)
	ctx, cancel := context.WithTimeout(context.Background(), commandTimeout)
	defer cancel()
	out, err := exec.CommandContext(ctx, name, args...).CombinedOutput()
	if err != nil {
		msg := strings.TrimSpace(string(out))
		if ctx.Err() == context.DeadlineExceeded {
			if msg == "" {
				return nil, fmt.Errorf("%s: timed out after %s", strings.Join(cmdline, " "), commandTimeout)
			}
			return nil, fmt.Errorf("%s: timed out after %s: %s", strings.Join(cmdline, " "), commandTimeout, msg)
		}
		if msg == "" {
			return nil, fmt.Errorf("%s: %w", strings.Join(cmdline, " "), err)
		}
		return nil, fmt.Errorf("%s: %w: %s", strings.Join(cmdline, " "), err, msg)
	}
	return out, nil
}
