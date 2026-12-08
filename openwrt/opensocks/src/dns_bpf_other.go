//go:build !linux

package main

import "fmt"

func attachDNSResponseFilter(int) error {
	return fmt.Errorf("packet filter is supported only on Linux")
}

func openDNSPacketSocket(string) (int, error) {
	return -1, fmt.Errorf("packet filter is supported only on Linux")
}

func recvDNSPacket(int, []byte) (int, error) {
	return 0, fmt.Errorf("packet filter is supported only on Linux")
}

func closeDNSPacketSocket(int) {}
