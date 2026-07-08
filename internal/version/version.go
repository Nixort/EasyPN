// Copyright Nixort & Itan Winter <https://github.com/Nixort/EasyPN> 2026.
//
// License: MIT
// You can find the license file in the project root.
//
// EasyPN — version 0.1.0
// The code was written for EasyPN.
// 9 july 2026

// Package version exposes build metadata.
//
// The Makefile can overwrite Version, Commit, and BuildDate via ldflags during
// release builds. The protocol version is kept separate so operators can see
// binary and wire compatibility information in one command.
package version

import (
	"fmt"
	"runtime"
)

// Version, Commit, and BuildDate are overwritten by release builds through
// -ldflags. Development builds keep explicit placeholder values.
var (
	Version   = "dev"
	Commit    = "none"
	BuildDate = "unknown"
)

// Protocol identifies the EasyPN wire-format version for local diagnostics.
// It is intentionally not advertised in HTTP headers to reduce fingerprinting.
const Protocol = "1"

// String formats human-readable build metadata for the -version flag.
func String(component string) string {
	return fmt.Sprintf("%s version=%s commit=%s build_date=%s go=%s protocol=%s", component, Version, Commit, BuildDate, runtime.Version(), Protocol)
}
