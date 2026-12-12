package proxy_test

import (
	"bufio"
	"encoding/binary"
	"io"
	"net"
	"testing"
	"time"

	"proxybridge/internal/proxy"
	"proxybridge/pkg/provider"
)

// startFakeSocks5UDPUpstream is a minimal SOCKS5 server supporting
// no-auth UDP ASSOCIATE, relaying datagrams to their real destinations.
func startFakeSocks5UDPUpstream(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go serveFakeSocks5UDP(t, conn)
		}
	}()
	return ln.Addr().String()
}

func serveFakeSocks5UDP(t *testing.T, conn net.Conn) {
	defer func() { _ = conn.Close() }()
	br := bufio.NewReader(conn)
	hdr := make([]byte, 2)
	if _, err := io.ReadFull(br, hdr); err != nil {
		return
	}
	methods := make([]byte, int(hdr[1]))
	if _, err := io.ReadFull(br, methods); err != nil {
		return
	}
	if _, err := conn.Write([]byte{0x05, 0x00}); err != nil {
		return
	}
	req := make([]byte, 10)
	if _, err := io.ReadFull(br, req); err != nil {
		return
	}
	if req[1] != 0x03 { // only UDP ASSOCIATE
		_, _ = conn.Write([]byte{0x05, 0x07, 0, 1, 0, 0, 0, 0, 0, 0})
		return
	}
	relay, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		return
	}
	defer func() { _ = relay.Close() }()
	ra := relay.LocalAddr().(*net.UDPAddr)
	reply := []byte{0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, byte(ra.Port >> 8), byte(ra.Port)}
	if _, err := conn.Write(reply); err != nil {
		return
	}
	go func() {
		buf := make([]byte, 1)
		for {
			if _, err := br.Read(buf); err != nil {
				_ = relay.Close()
				return
			}
		}
	}()
	buf := make([]byte, 65535)
	var client *net.UDPAddr
	for {
		n, addr, err := relay.ReadFromUDP(buf)
		if err != nil {
			return
		}
		if client == nil {
			client = addr
		}
		if n < 10 || buf[3] != 0x01 {
			continue
		}
		dst := &net.UDPAddr{
			IP:   net.IPv4(buf[4], buf[5], buf[6], buf[7]),
			Port: int(binary.BigEndian.Uint16(buf[8:10])),
		}
		payload := append([]byte(nil), buf[10:n]...)
		go func() {
			c, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
			if err != nil {
				return
			}
			defer func() { _ = c.Close() }()
			_ = c.SetDeadline(time.Now().Add(5 * time.Second))
			if _, err := c.WriteToUDP(payload, dst); err != nil {
				return
			}
			resp := make([]byte, 65535)
			m, _, err := c.ReadFromUDP(resp)
			if err != nil {
				return
			}
			hdr := []byte{0, 0, 0, 0x01, dst.IP.To4()[0], dst.IP.To4()[1], dst.IP.To4()[2], dst.IP.To4()[3], byte(dst.Port >> 8), byte(dst.Port)}
			_, _ = relay.WriteToUDP(append(hdr, resp[:m]...), client)
		}()
	}
}

func startUDPEcho(t *testing.T) *net.UDPAddr {
	t.Helper()
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	go func() {
		buf := make([]byte, 65535)
		for {
			n, addr, err := conn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			_, _ = conn.WriteToUDP(buf[:n], addr)
		}
	}()
	return conn.LocalAddr().(*net.UDPAddr)
}

func TestForwarderUDPAssociateViaSocks5Upstream(t *testing.T) {
	// Some sandboxes (this VM) block sendto() from unconnected UDP
	// sockets, which any relay reply path needs. Probe and skip there;
	// CI and Android run the full assertion.
	probeSrv, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = probeSrv.Close() }()
	probeCli, err := net.DialUDP("udp", nil, probeSrv.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = probeCli.Close() }()
	go func() {
		buf := make([]byte, 16)
		n, addr, err := probeSrv.ReadFromUDP(buf)
		if err == nil {
			_, _ = probeSrv.WriteToUDP(buf[:n], addr)
		}
	}()
	_ = probeCli.SetDeadline(time.Now().Add(2 * time.Second))
	_, _ = probeCli.Write([]byte("probe"))
	if _, err := probeCli.Read(make([]byte, 16)); err != nil {
		t.Skipf("UDP relay replies unavailable in this environment: %v", err)
	}

	upAddr := startFakeSocks5UDPUpstream(t)
	echoAddr := startUDPEcho(t)
	host, port, _ := net.SplitHostPort(upAddr)
	_ = port

	cred := provider.ResolvedCredential{
		Protocol: provider.ProtocolSOCKS5,
		Endpoint: "socks5://" + upAddr,
		Host:     host,
	}
	fwd, err := proxy.StartForwarder(cred, proxy.ForwarderOptions{
		AllowLoopbackForTest: true,
		AllowLocalUpstream:   true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = fwd.Close() }()

	user, pass := fwd.SessionCredentials()
	ctrl, err := net.DialTimeout("tcp", fwd.Addr(), 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ctrl.Close() }()
	_ = ctrl.SetDeadline(time.Now().Add(10 * time.Second))
	br := bufio.NewReader(ctrl)

	if _, err := ctrl.Write([]byte{0x05, 0x01, 0x02}); err != nil {
		t.Fatal(err)
	}
	sel := make([]byte, 2)
	if _, err := io.ReadFull(br, sel); err != nil || sel[1] != 0x02 {
		t.Fatalf("auth selection: %v %v", sel, err)
	}
	frame := []byte{0x01, byte(len(user))}
	frame = append(frame, user...)
	frame = append(frame, byte(len(pass)))
	frame = append(frame, pass...)
	if _, err := ctrl.Write(frame); err != nil {
		t.Fatal(err)
	}
	authResp := make([]byte, 2)
	if _, err := io.ReadFull(br, authResp); err != nil || authResp[1] != 0x00 {
		t.Fatalf("auth: %v %v", authResp, err)
	}
	if _, err := ctrl.Write([]byte{0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0}); err != nil {
		t.Fatal(err)
	}
	reply := make([]byte, 10)
	if _, err := io.ReadFull(br, reply); err != nil {
		t.Fatal(err)
	}
	if reply[1] != 0x00 {
		t.Fatalf("udp associate refused rep=%d", reply[1])
	}
	relayAddr := &net.UDPAddr{
		IP:   net.IPv4(reply[4], reply[5], reply[6], reply[7]),
		Port: int(binary.BigEndian.Uint16(reply[8:10])),
	}

	udp, err := net.DialUDP("udp", nil, relayAddr)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = udp.Close() }()
	_ = udp.SetDeadline(time.Now().Add(5 * time.Second))

	pkt := []byte{0, 0, 0, 0x01, 127, 0, 0, 1, byte(echoAddr.Port >> 8), byte(echoAddr.Port)}
	pkt = append(pkt, []byte("ping-udp")...)
	if _, err := udp.Write(pkt); err != nil {
		t.Fatal(err)
	}
	resp := make([]byte, 65535)
	n, err := udp.Read(resp)
	if err != nil {
		t.Fatalf("no udp reply: %v", err)
	}
	if n < 10 || string(resp[10:n]) != "ping-udp" {
		t.Fatalf("unexpected udp reply: %q", resp[:n])
	}
}

func TestForwarderUDPAssociateRefusedForHTTPUpstream(t *testing.T) {
	cred := provider.ResolvedCredential{
		Protocol: provider.ProtocolHTTPS,
		Endpoint: "http://127.0.0.1:9",
		Host:     "127.0.0.1",
	}
	fwd, err := proxy.StartForwarder(cred, proxy.ForwarderOptions{
		AllowLoopbackForTest: true,
		AllowLocalUpstream:   true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = fwd.Close() }()

	user, pass := fwd.SessionCredentials()
	ctrl, err := net.DialTimeout("tcp", fwd.Addr(), 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ctrl.Close() }()
	_ = ctrl.SetDeadline(time.Now().Add(10 * time.Second))
	br := bufio.NewReader(ctrl)
	_, _ = ctrl.Write([]byte{0x05, 0x01, 0x02})
	sel := make([]byte, 2)
	_, _ = io.ReadFull(br, sel)
	frame := []byte{0x01, byte(len(user))}
	frame = append(frame, user...)
	frame = append(frame, byte(len(pass)))
	frame = append(frame, pass...)
	_, _ = ctrl.Write(frame)
	authResp := make([]byte, 2)
	_, _ = io.ReadFull(br, authResp)
	_, _ = ctrl.Write([]byte{0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
	reply := make([]byte, 10)
	if _, err := io.ReadFull(br, reply); err != nil {
		t.Fatal(err)
	}
	if reply[1] != 0x07 {
		t.Fatalf("expected command-unsupported rep=7, got %d", reply[1])
	}
}
