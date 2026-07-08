// Copyright Nixort & Itan Winter <https://github.com/Nixort/EasyPN> 2026.
//
// License: MIT
// You can find the license file in the project root.
//
// EasyPN — version 0.1.0
// The code was written for EasyPN.
// 9 july 2026

//go:build linux

// Package netsetup tests cleanup ordering and interface-name validation.
//
// Cleanup behavior is production-critical because EasyPN changes global network
// state. These tests make sure teardown is LIFO and idempotent.
package netsetup

import "testing"

// TestCleanupRunsInReverseOrder verifies LIFO cleanup, which matches how network
// state dependencies are created during startup.
func TestCleanupRunsInReverseOrder(t *testing.T) {
	var c Cleanup
	var got []string
	c.Add("first", func() error {
		got = append(got, "first")
		return nil
	})
	c.Add("second", func() error {
		got = append(got, "second")
		return nil
	})

	c.Run(t.Logf)

	want := []string{"second", "first"}
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("got %v, want %v", got, want)
		}
	}
}

// TestCleanupRunsOnlyOnce ensures repeated cleanup calls cannot run destructive
// rollback steps more than once.
func TestCleanupRunsOnlyOnce(t *testing.T) {
	var c Cleanup
	count := 0
	c.Add("one", func() error {
		count++
		return nil
	})
	c.Run(t.Logf)
	c.Run(t.Logf)
	if count != 1 {
		t.Fatalf("cleanup ran %d times, want 1", count)
	}
}

// TestValidateInterfaceName covers the conservative interface-name policy used
// before passing names into system commands.
func TestValidateInterfaceName(t *testing.T) {
	valid := []string{"easypn0", "ep-0", "ep_0", "ep.0"}
	for _, name := range valid {
		if err := ValidateInterfaceName(name); err != nil {
			t.Fatalf("%q should be valid: %v", name, err)
		}
	}
	invalid := []string{"", "this-name-is-way-too-long", "bad/name", "bad name", "bad:name"}
	for _, name := range invalid {
		if err := ValidateInterfaceName(name); err == nil {
			t.Fatalf("%q should be invalid", name)
		}
	}
}
