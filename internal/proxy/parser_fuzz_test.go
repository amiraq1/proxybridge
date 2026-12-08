package proxy_test

import (
	"bytes"
	"encoding/binary"
	"testing"

	"proxybridge/internal/proxy"
)

func FuzzHTTPConnectParsing(f *testing.F) {
	seeds := []string{
		"example.com:443",
		"[2001:db8::1]:443",
		"127.0.0.1:8080",
		"[::ffff:127.0.0.1]:80",
		"proxy.example.com:0",
		"proxy.example.com:70000",
		"user:pass@evil.com:443",
		"example.com:443/path?x=1",
		"example.com\r\nInjected: yes:80",
		"",
		":443",
	}
	for _, s := range seeds {
		f.Add(s)
	}

	f.Fuzz(func(t *testing.T, raw string) {
		host, port, normalized, err := proxy.ParseHTTPConnectTarget(raw)
		if err != nil {
			return
		}
		if host == "" || port == 0 || normalized == "" {
			t.Fatalf("ParseHTTPConnectTarget accepted empty host/port/normalized for %q", raw)
		}
		_ = proxy.IsTargetBlocked(host, proxy.ForwarderOptions{})
	})
}

func FuzzSOCKS5ProtocolParsing(f *testing.F) {
	// Greeting + IPv4 CONNECT
	f.Add([]byte{0x05, 0x01, 0x02})
	f.Add([]byte{0x05, 0x02, 0x00, 0x02})
	// RFC 1929 user/pass: ver=1, ulen=4 "user", plen=4 "pass"
	f.Add([]byte{0x01, 0x04, 'u', 's', 'e', 'r', 0x04, 'p', 'a', 's', 's'})
	// SOCKS5 CONNECT IPv4 93.184.216.34:443
	f.Add([]byte{0x05, 0x01, 0x00, 0x01, 93, 184, 216, 34, 0x01, 0xbb})
	// SOCKS5 CONNECT domain example.com:80
	f.Add([]byte{0x05, 0x01, 0x00, 0x03, 11, 'e', 'x', 'a', 'm', 'p', 'l', 'e', '.', 'c', 'o', 'm', 0x00, 0x50})
	// SOCKS5 CONNECT IPv6 ::1:443
	f.Add([]byte{0x05, 0x01, 0x00, 0x04, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0x01, 0xbb})
	// Malformed frames
	f.Add([]byte{0x04, 0x01, 0x00})
	f.Add([]byte{0x05, 0x01, 0x01, 0x01, 1, 2, 3, 4, 0, 0})
	f.Add([]byte{})

	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = proxy.ParseSOCKS5Greeting(bytes.NewReader(data))
		_, _, _ = proxy.ParseSOCKS5UserPass(bytes.NewReader(data))
		cmd, host, port, err := proxy.ParseSOCKS5Request(bytes.NewReader(data))
		if err == nil {
			if port == 0 || host == "" {
				t.Fatalf("ParseSOCKS5Request returned invalid host=%q port=%d cmd=%d", host, port, cmd)
			}
			_ = proxy.IsTargetBlocked(host, proxy.ForwarderOptions{})
		}

		// Also feed normalized synthetic SOCKS5 CONNECT request from arbitrary payload bytes.
		if len(data) >= 2 && len(data) <= 250 {
			var frame bytes.Buffer
			frame.Write([]byte{0x05, 0x01, 0x00, 0x03, byte(len(data))})
			frame.Write(data)
			var portBuf [2]byte
			binary.BigEndian.PutUint16(portBuf[:], 443)
			frame.Write(portBuf[:])
			_, _, _, _ = proxy.ParseSOCKS5Request(&frame)
		}
	})
}
