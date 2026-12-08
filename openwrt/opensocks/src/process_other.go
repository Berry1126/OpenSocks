//go:build !linux

package main

func terminatePID(int) error {
	return nil
}
