//go:build linux

package main

import "syscall"

func terminatePID(pid int) error {
	return syscall.Kill(pid, syscall.SIGTERM)
}
