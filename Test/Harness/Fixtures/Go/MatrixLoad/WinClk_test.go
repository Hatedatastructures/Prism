//go:build windows

package main

import (
	"os"
	"syscall"
	"testing"
)

func TestWindowSharingViolationIsTransient(t *testing.T) {
	if !windowFileTransient(&os.PathError{Op: "open", Path: "barrier", Err: syscall.Errno(32)}) {
		t.Fatal("Windows sharing violation should be retried until the barrier deadline")
	}
	if windowFileTransient(&os.PathError{Op: "open", Path: "barrier", Err: syscall.Errno(5)}) {
		t.Fatal("access denied must not be treated as a transient sharing violation")
	}
}
