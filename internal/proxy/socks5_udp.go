package proxy

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"sync"
	"time"
)

// SOCKS5 UDP ASSOCIATE support (RFC 1928 §7) for the local forwarder.
//
// Honest capability rule (RFC-004 §5): UDP is relayed only when the
// upstream itself is a SOCKS5 proxy that accepts UDP ASSOCIATE. For
// HTTP/HTTPS upstreams the command is refused with
// socks5RepCommandUnsupported — never silently dropped or faked.
//
// The relay binds loopback only, accepts datagrams from a single learned
// client address, enforces the same destination egress policy as TCP
// CONNECT on every datagram, and dies with its TCP control connection.

const (
	socks5CmdUDPAssociate = 0x03
	maxUDPDatagram        = 65535
)

// handleUDPAssociate runs one UDP association. conn is the authenticated
// TCP control connection; br may hold buffered bytes from it.
func (f *Forwarder) handleUDPAssociate(conn net.Conn, br *bufio.Reader, reqHost string, reqPort uint16) {
	// Bind the association to the authenticated TCP client's IP
	// (RFC 1928: drop datagrams from any other source address). A
	// non-unspecified requested address must match it too.
	expectedIP := tcpRemoteIP(conn)
	if reqHost != "" && reqHost != "0.0.0.0" && reqHost != "::" {
		if rip := net.ParseIP(reqHost); rip == nil || expectedIP == nil || !rip.Equal(expectedIP) {
			_, _ = conn.Write(socks5ReplyPacket(socks5RepRuleNotAllowed))
			return
		}
	}
	up, err := f.snapshotUpstreamURL()
	if err != nil || !isSOCKS5Scheme(up.Scheme) {
		_, _ = conn.Write(socks5ReplyPacket(socks5RepCommandUnsupported))
		return
	}

	// Local relay socket the client sends datagrams to.
	relay, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		_, _ = conn.Write(socks5ReplyPacket(socks5RepGeneralFailure))
		return
	}
	defer func() { _ = relay.Close() }()

	// Upstream association: TCP control + UDP relay endpoint.
	upRelayAddr, upControl, err := f.dialUpstreamUDPAssociate(up)
	if err != nil {
		_, _ = conn.Write(socks5ReplyPacket(socks5RepHostUnreachable))
		return
	}
	defer func() { _ = upControl.Close() }()

	// Egress socket MUST go through the upstream dialer so socket policy
	// and the ADR-1 protect() hook in Dialer.Control apply to UDP exactly
	// as to TCP. A bare net.DialUDP would bypass both.
	dialCtx, dialCancel := context.WithTimeout(f.baseCtx, f.opts.DialTimeout)
	upConn, err := newUpstreamDialer(f.opts).DialContext(dialCtx, "udp", upRelayAddr.String())
	dialCancel()
	if err != nil {
		_, _ = conn.Write(socks5ReplyPacket(socks5RepHostUnreachable))
		return
	}
	upUDP, ok := upConn.(*net.UDPConn)
	if !ok {
		_ = upConn.Close()
		_, _ = conn.Write(socks5ReplyPacket(socks5RepGeneralFailure))
		return
	}
	defer func() { _ = upUDP.Close() }()

	relayAddr := relay.LocalAddr().(*net.UDPAddr)
	if _, err := conn.Write(socks5ReplyWithAddr(relayAddr)); err != nil {
		return
	}
	_ = conn.SetDeadline(time.Time{})

	// Association ends when the control connection closes or the
	// forwarder shuts down.
	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, 1)
		for {
			if _, err := br.Read(buf); err != nil {
				return
			}
		}
	}()
	upDone := make(chan struct{})
	go func() {
		defer close(upDone)
		buf := make([]byte, 1)
		for {
			if _, err := upControl.Read(buf); err != nil {
				return
			}
		}
	}()
	go func() {
		select {
		case <-f.baseCtx.Done():
		case <-done:
		case <-upDone:
		}
		_ = relay.Close()
		_ = upUDP.Close()
		_ = conn.Close()
	}()

	assoc := &udpAssociation{expectedIP: expectedIP, expectedPort: reqPort}
	go f.udpUpstreamToClient(relay, upUDP, assoc)
	f.udpClientToUpstream(relay, upUDP, assoc)
}

// udpClientToUpstream forwards client datagrams to the upstream relay,
// enforcing egress policy per destination.
func (f *Forwarder) udpClientToUpstream(relay, upUDP *net.UDPConn, assoc *udpAssociation) {
	buf := make([]byte, maxUDPDatagram)
	var clientAddr *net.UDPAddr
	for {
		n, addr, err := relay.ReadFromUDP(buf)
		if err != nil {
			return
		}
		if assoc.expectedIP != nil && !addr.IP.Equal(assoc.expectedIP) {
			continue // datagram from an unexpected source IP: drop
		}
		if clientAddr != nil && addr.Port != clientAddr.Port {
			continue
		}
		if assoc.expectedPort != 0 && uint16(addr.Port) != assoc.expectedPort {
			continue
		}
		host, port, _, err := parseSOCKS5UDPHeader(buf[:n])
		if err != nil {
			continue // never pin the client port on an invalid datagram
		}
		if clientAddr == nil {
			clientAddr = addr
			assoc.setClient(addr)
		}
		target := net.JoinHostPort(host, strconv.Itoa(int(port)))
		if f.isDestinationBlocked(f.baseCtx, target) {
			continue
		}
		// Forward the datagram verbatim; the upstream relay parses the
		// same RFC 1928 UDP header.
		if _, err := upUDP.Write(buf[:n]); err != nil {
			return
		}
	}
}

func (f *Forwarder) udpUpstreamToClient(relay, upUDP *net.UDPConn, assoc *udpAssociation) {
	buf := make([]byte, maxUDPDatagram)
	for {
		n, err := upUDP.Read(buf)
		if err != nil {
			return
		}
		client := assoc.client()
		if client == nil {
			continue
		}
		if _, _, _, err := parseSOCKS5UDPHeader(buf[:n]); err != nil {
			continue
		}
		if _, err := relay.WriteToUDP(buf[:n], client); err != nil {
			return
		}
	}
}

// parseSOCKS5UDPHeader validates RSV/FRAG and returns destination + payload offset.
func parseSOCKS5UDPHeader(pkt []byte) (string, uint16, int, error) {
	if len(pkt) < 4 {
		return "", 0, 0, errors.New("proxy: short socks5 udp datagram")
	}
	if pkt[0] != 0x00 || pkt[1] != 0x00 {
		return "", 0, 0, errors.New("proxy: non-zero socks5 udp reserved bytes")
	}
	if pkt[2] != 0x00 {
		return "", 0, 0, errors.New("proxy: fragmented socks5 udp not supported")
	}
	atyp := pkt[3]
	off := 4
	var host string
	switch atyp {
	case socks5AtypIPv4:
		if len(pkt) < off+4+2 {
			return "", 0, 0, errors.New("proxy: short socks5 udp ipv4")
		}
		host = netip.AddrFrom4([4]byte(pkt[off : off+4])).String()
		off += 4
	case socks5AtypDomain:
		if len(pkt) < off+1 {
			return "", 0, 0, errors.New("proxy: short socks5 udp domain")
		}
		l := int(pkt[off])
		off++
		if l == 0 || len(pkt) < off+l+2 {
			return "", 0, 0, errors.New("proxy: invalid socks5 udp domain")
		}
		host = string(pkt[off : off+l])
		off += l
	case socks5AtypIPv6:
		if len(pkt) < off+16+2 {
			return "", 0, 0, errors.New("proxy: short socks5 udp ipv6")
		}
		host = netip.AddrFrom16([16]byte(pkt[off : off+16])).Unmap().String()
		off += 16
	default:
		return "", 0, 0, fmt.Errorf("proxy: unsupported socks5 udp atyp %d", atyp)
	}
	port := binary.BigEndian.Uint16(pkt[off : off+2])
	if port == 0 {
		return "", 0, 0, errors.New("proxy: invalid socks5 udp port 0")
	}
	return host, port, off + 2, nil
}

func socks5ReplyWithAddr(addr *net.UDPAddr) []byte {
	ip := addr.IP.To4()
	if ip == nil {
		ip = net.IPv4(127, 0, 0, 1)
	}
	pkt := []byte{socks5Version, socks5RepSuccess, 0x00, socks5AtypIPv4}
	pkt = append(pkt, ip...)
	var p [2]byte
	binary.BigEndian.PutUint16(p[:], uint16(addr.Port))
	return append(pkt, p[:]...)
}

// udpAssociation tracks the single learned client address.
type udpAssociation struct {
	expectedIP   net.IP
	expectedPort uint16
	mu           sync.Mutex
	clientAddr   *net.UDPAddr
}

func tcpRemoteIP(conn net.Conn) net.IP {
	if tcpAddr, ok := conn.RemoteAddr().(*net.TCPAddr); ok {
		return tcpAddr.IP
	}
	host, _, err := net.SplitHostPort(conn.RemoteAddr().String())
	if err != nil {
		return nil
	}
	return net.ParseIP(host)
}

func (a *udpAssociation) setClient(addr *net.UDPAddr) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.clientAddr = addr
}

func (a *udpAssociation) client() *net.UDPAddr {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.clientAddr
}

// dialUpstreamUDPAssociate opens the upstream SOCKS5 control connection,
// authenticates if needed, requests UDP ASSOCIATE, and returns the
// upstream relay UDP address plus the control connection (must stay open
// for the association lifetime).
func (f *Forwarder) dialUpstreamUDPAssociate(up *url.URL) (*net.UDPAddr, net.Conn, error) {
	defer func() { up.User = nil }()
	ctx, cancel := context.WithTimeout(f.baseCtx, f.opts.DialTimeout)
	defer cancel()
	dialer := newUpstreamDialer(f.opts)
	conn, err := dialer.DialContext(ctx, "tcp", up.Host)
	if err != nil {
		return nil, nil, err
	}
	fail := func(err error) (*net.UDPAddr, net.Conn, error) {
		_ = conn.Close()
		return nil, nil, err
	}
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}
	br := bufio.NewReader(conn)

	user, pass := "", ""
	if up.User != nil {
		user = up.User.Username()
		pass, _ = up.User.Password()
	}
	methods := []byte{socks5AuthNone}
	if user != "" {
		methods = []byte{socks5AuthUserPass}
	}
	greet := append([]byte{socks5Version, byte(len(methods))}, methods...)
	if _, err := conn.Write(greet); err != nil {
		return fail(err)
	}
	var sel [2]byte
	if _, err := io.ReadFull(br, sel[:]); err != nil {
		return fail(err)
	}
	// The server must select exactly a method we offered (RFC 1928).
	wantMethod := byte(socks5AuthNone)
	if user != "" {
		wantMethod = socks5AuthUserPass
	}
	if sel[0] != socks5Version || sel[1] != wantMethod {
		return fail(errors.New("proxy: upstream socks5 selected unoffered auth method"))
	}
	if sel[1] == socks5AuthUserPass {
		if user == "" || len(user) > 255 || len(pass) > 255 {
			return fail(errors.New("proxy: upstream socks5 credentials invalid"))
		}
		frame := []byte{socks5UserPassVersion, byte(len(user))}
		frame = append(frame, user...)
		frame = append(frame, byte(len(pass)))
		frame = append(frame, pass...)
		if _, err := conn.Write(frame); err != nil {
			return fail(err)
		}
		var authResp [2]byte
		if _, err := io.ReadFull(br, authResp[:]); err != nil {
			return fail(err)
		}
		if authResp[0] != socks5UserPassVersion || authResp[1] != 0x00 {
			return fail(errors.New("proxy: upstream socks5 auth failed"))
		}
	}

	// UDP ASSOCIATE with unspecified client address.
	req := []byte{socks5Version, socks5CmdUDPAssociate, 0x00, socks5AtypIPv4, 0, 0, 0, 0, 0, 0}
	if _, err := conn.Write(req); err != nil {
		return fail(err)
	}
	cmd, host, port, err := ParseSOCKS5Request(br)
	if err != nil {
		return fail(err)
	}
	_ = cmd
	// ParseSOCKS5Request returns (cmd, host, port); for a reply the second
	// byte is REP, surfaced as cmd here.
	if cmd != socks5RepSuccess {
		return fail(fmt.Errorf("proxy: upstream udp associate refused rep=%d", cmd))
	}
	relayIP := net.ParseIP(host)
	if relayIP == nil {
		// Domain BND.ADDR would need DNS resolution; doing it via the
		// system resolver could leak outside the tunnel. Refuse until a
		// protected resolver exists (PR-03 PoC rule).
		return fail(errors.New("proxy: upstream udp relay domain address refused"))
	}
	if relayIP.IsUnspecified() {
		// Relay on same host as the control connection.
		if tcpAddr, ok := conn.RemoteAddr().(*net.TCPAddr); ok {
			relayIP = tcpAddr.IP
		}
	}
	if addr, ok := netip.AddrFromSlice(relayIP); !ok || isUpstreamAddrBlocked(addr, f.opts) {
		return fail(errors.New("proxy: upstream udp relay address blocked by policy"))
	}
	_ = conn.SetDeadline(time.Time{})
	return &net.UDPAddr{IP: relayIP, Port: int(port)}, conn, nil
}
