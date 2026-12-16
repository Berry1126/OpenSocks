package main

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/md5"
	"crypto/rand"
	"fmt"
	"io"
	"net"
	"strings"
	"time"
)

func cfbsKeySize(method string) int {
	switch strings.ToLower(strings.TrimSpace(method)) {
	case "aes-256-cfb":
		return 32
	case "aes-192-cfb":
		return 24
	case "aes-128-cfb":
		return 16
	default:
		return 0
	}
}

func evpBytesToKey(password string, keyLen int) []byte {
	if keyLen <= 0 {
		return nil
	}
	var key, prev []byte
	pass := []byte(password)
	for len(key) < keyLen {
		h := md5.New()
		if len(prev) > 0 {
			h.Write(prev)
		}
		h.Write(pass)
		prev = h.Sum(nil)
		key = append(key, prev...)
	}
	return key[:keyLen]
}

func probeShadowsocksEndpoint(slot proxySlotConfig, timeout time.Duration) error {
	if strings.TrimSpace(slot.Endpoint) == "" {
		return fmt.Errorf("empty upstream endpoint")
	}
	if timeout <= 0 {
		timeout = 6 * time.Second
	}
	conn, err := net.DialTimeout("tcp", slot.Endpoint, timeout)
	if err != nil {
		return err
	}
	defer conn.Close()

	keySize := cfbsKeySize(slot.Method)
	if keySize == 0 {
		return nil
	}
	_ = conn.SetDeadline(time.Now().Add(timeout))

	key := evpBytesToKey(slot.Password, keySize)
	block, err := aes.NewCipher(key)
	if err != nil {
		return err
	}
	clientIV := make([]byte, aes.BlockSize)
	if _, err := io.ReadFull(rand.Reader, clientIV); err != nil {
		return err
	}

	const probeHost = "connect.rom.miui.com"
	const httpReq = "HEAD /generate_204 HTTP/1.1\r\nHost: connect.rom.miui.com\r\nConnection: close\r\n\r\n"
	plain := make([]byte, 0, 1+1+len(probeHost)+2+len(httpReq))
	plain = append(plain, 0x03, byte(len(probeHost)))
	plain = append(plain, probeHost...)
	plain = append(plain, 0x00, 80)
	plain = append(plain, httpReq...)

	packet := make([]byte, aes.BlockSize+len(plain))
	copy(packet, clientIV)
	cipher.NewCFBEncrypter(block, clientIV).XORKeyStream(packet[aes.BlockSize:], plain)
	if _, err := conn.Write(packet); err != nil {
		return err
	}

	serverIV := make([]byte, aes.BlockSize)
	if _, err := io.ReadFull(conn, serverIV); err != nil {
		return fmt.Errorf("upstream handshake failed: %w", err)
	}
	encReply := make([]byte, 7)
	if _, err := io.ReadFull(conn, encReply); err != nil {
		return fmt.Errorf("upstream response truncated: %w", err)
	}
	reply := make([]byte, len(encReply))
	cipher.NewCFBDecrypter(block, serverIV).XORKeyStream(reply, encReply)
	if !bytes.HasPrefix(reply, []byte("HTTP/")) {
		return fmt.Errorf("unexpected upstream response prefix")
	}
	return nil
}
