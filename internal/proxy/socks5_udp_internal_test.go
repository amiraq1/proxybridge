package proxy

import "testing"

func TestParseSOCKS5UDPHeader(t *testing.T) {
	// IPv4
	host, port, off, err := parseSOCKS5UDPHeader([]byte{0, 0, 0, 1, 8, 8, 8, 8, 0, 53, 1, 2})
	if err != nil || host != "8.8.8.8" || port != 53 || off != 10 {
		t.Fatalf("ipv4: %s %d %d %v", host, port, off, err)
	}
	// Domain
	pkt := []byte{0, 0, 0, 3, 11}
	pkt = append(pkt, []byte("example.com")...)
	pkt = append(pkt, 0, 53, 9)
	host, port, _, err = parseSOCKS5UDPHeader(pkt)
	if err != nil || host != "example.com" || port != 53 {
		t.Fatalf("domain: %s %d %v", host, port, err)
	}
	// IPv6
	pkt6 := []byte{0, 0, 0, 4}
	pkt6 = append(pkt6, make([]byte, 15)...)
	pkt6 = append(pkt6, 1, 0, 53)
	host, port, off, err = parseSOCKS5UDPHeader(pkt6)
	if err != nil || host != "::1" || port != 53 || off != 22 {
		t.Fatalf("ipv6: %s %d %d %v", host, port, off, err)
	}
	// Malformed: fragmented, reserved, short, bad atyp, port 0
	for name, bad := range map[string][]byte{
		"fragmented": {0, 0, 1, 1, 8, 8, 8, 8, 0, 53},
		"reserved":   {1, 0, 0, 1, 8, 8, 8, 8, 0, 53},
		"short":      {0, 0, 0},
		"bad atyp":   {0, 0, 0, 9, 8, 8, 8, 8, 0, 53},
		"port zero":  {0, 0, 0, 1, 8, 8, 8, 8, 0, 0},
		"truncated":  {0, 0, 0, 1, 8, 8},
	} {
		if _, _, _, err := parseSOCKS5UDPHeader(bad); err == nil {
			t.Fatalf("%s: expected error", name)
		}
	}
}
