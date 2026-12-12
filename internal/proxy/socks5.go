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
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	socks5Version         = 0x05
	socks5AuthNone        = 0x00
	socks5AuthUserPass    = 0x02
	socks5AuthNoAccept    = 0xFF
	socks5UserPassVersion = 0x01

	socks5CmdConnect = 0x01

	socks5AtypIPv4   = 0x01
	socks5AtypDomain = 0x03
	socks5AtypIPv6   = 0x04

	socks5RepSuccess            = 0x00
	socks5RepGeneralFailure     = 0x01
	socks5RepRuleNotAllowed     = 0x02
	socks5RepHostUnreachable    = 0x04
	socks5RepCommandUnsupported = 0x07
	socks5RepAddrUnsupported    = 0x08
)

// ParseSOCKS5Greeting parses an RFC 1928 client greeting (VER + NMETHODS + METHODS).
func ParseSOCKS5Greeting(r io.Reader) ([]byte, error) {
	var hdr [2]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	if hdr[0] != socks5Version {
		return nil, fmt.Errorf("proxy: invalid socks5 version %d", hdr[0])
	}
	n := int(hdr[1])
	if n <= 0 {
		return nil, errors.New("proxy: socks5 greeting offered zero auth methods")
	}
	methods := make([]byte, n)
	if _, err := io.ReadFull(r, methods); err != nil {
		return nil, err
	}
	return methods, nil
}

// ParseSOCKS5UserPass parses an RFC 1929 Username/Password subnegotiation frame.
func ParseSOCKS5UserPass(r io.Reader) (string, string, error) {
	var hdr [2]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return "", "", err
	}
	if hdr[0] != socks5UserPassVersion {
		return "", "", fmt.Errorf("proxy: invalid socks5 auth version %d", hdr[0])
	}
	uLen := int(hdr[1])
	if uLen == 0 {
		return "", "", errors.New("proxy: empty socks5 username")
	}
	uBuf := make([]byte, uLen)
	if _, err := io.ReadFull(r, uBuf); err != nil {
		return "", "", err
	}

	var pLenBuf [1]byte
	if _, err := io.ReadFull(r, pLenBuf[:]); err != nil {
		return "", "", err
	}
	pLen := int(pLenBuf[0])
	if pLen == 0 {
		return "", "", errors.New("proxy: empty socks5 password")
	}
	pBuf := make([]byte, pLen)
	if _, err := io.ReadFull(r, pBuf); err != nil {
		return "", "", err
	}
	user := string(uBuf)
	pass := string(pBuf)
	for i := range uBuf {
		uBuf[i] = 0
	}
	for i := range pBuf {
		pBuf[i] = 0
	}
	return user, pass, nil
}

// ParseSOCKS5Request parses an RFC 1928 CONNECT/address request frame.
func ParseSOCKS5Request(r io.Reader) (byte, string, uint16, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return 0, "", 0, err
	}
	if hdr[0] != socks5Version {
		return 0, "", 0, fmt.Errorf("proxy: invalid socks5 request version %d", hdr[0])
	}
	if hdr[2] != 0x00 {
		return 0, "", 0, errors.New("proxy: non-zero socks5 reserved byte")
	}
	cmd := hdr[1]
	atyp := hdr[3]

	var host string
	switch atyp {
	case socks5AtypIPv4:
		var ip [4]byte
		if _, err := io.ReadFull(r, ip[:]); err != nil {
			return 0, "", 0, err
		}
		host = netip.AddrFrom4(ip).String()
	case socks5AtypDomain:
		var l [1]byte
		if _, err := io.ReadFull(r, l[:]); err != nil {
			return 0, "", 0, err
		}
		domLen := int(l[0])
		if domLen == 0 {
			return 0, "", 0, errors.New("proxy: empty socks5 domain name")
		}
		dom := make([]byte, domLen)
		if _, err := io.ReadFull(r, dom); err != nil {
			return 0, "", 0, err
		}
		host = strings.TrimSpace(string(dom))
		if host == "" || strings.ContainsAny(host, " \t\r\n\x00/\\@?#") {
			return 0, "", 0, errors.New("proxy: invalid socks5 domain host")
		}
	case socks5AtypIPv6:
		var ip [16]byte
		if _, err := io.ReadFull(r, ip[:]); err != nil {
			return 0, "", 0, err
		}
		host = netip.AddrFrom16(ip).Unmap().String()
	default:
		return 0, "", 0, fmt.Errorf("proxy: unsupported socks5 atyp %d", atyp)
	}

	var portBuf [2]byte
	if _, err := io.ReadFull(r, portBuf[:]); err != nil {
		return 0, "", 0, err
	}
	port := binary.BigEndian.Uint16(portBuf[:])
	if port == 0 && cmd != 0x03 { // UDP ASSOCIATE may carry 0.0.0.0:0
		return 0, "", 0, errors.New("proxy: invalid socks5 port 0")
	}
	return cmd, host, port, nil
}

// ParseHTTPConnectTarget validates and normalizes an HTTP CONNECT authority target (host:port).
func ParseHTTPConnectTarget(rawTarget string) (string, uint16, string, error) {
	if rawTarget == "" || strings.ContainsAny(rawTarget, " \t\r\n\x00/\\@?#") {
		return "", 0, "", errors.New("proxy: invalid CONNECT target characters")
	}
	host, portStr, err := net.SplitHostPort(rawTarget)
	if err != nil {
		return "", 0, "", fmt.Errorf("proxy: invalid CONNECT host:port: %w", err)
	}
	host = strings.TrimSpace(host)
	if host == "" || strings.ContainsAny(host, " \t\r\n\x00/\\@?#[]") {
		return "", 0, "", errors.New("proxy: invalid CONNECT host")
	}
	p, err := strconv.Atoi(portStr)
	if err != nil || p < 1 || p > 65535 {
		return "", 0, "", errors.New("proxy: CONNECT port must be 1..65535")
	}
	normalized := net.JoinHostPort(host, strconv.Itoa(p))
	return host, uint16(p), normalized, nil
}

func (f *Forwarder) handleSOCKS5Conn(conn net.Conn) {
	defer func() { _ = conn.Close() }()

	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	br := bufio.NewReader(conn)

	methods, err := ParseSOCKS5Greeting(br)
	if err != nil {
		return
	}

	hasUserPass := false
	for _, m := range methods {
		if m == socks5AuthUserPass {
			hasUserPass = true
			break
		}
	}
	if !hasUserPass {
		// Reject NO AUTH (0x00) and all unsupported methods per RFC-003.
		_, _ = conn.Write([]byte{socks5Version, socks5AuthNoAccept})
		return
	}
	if _, err := conn.Write([]byte{socks5Version, socks5AuthUserPass}); err != nil {
		return
	}

	user, pass, err := ParseSOCKS5UserPass(br)
	if err != nil {
		_, _ = conn.Write([]byte{socks5UserPassVersion, 0x01})
		return
	}
	if !f.authorizeUserPass(user, pass) {
		_, _ = conn.Write([]byte{socks5UserPassVersion, 0x01})
		return
	}
	if _, err := conn.Write([]byte{socks5UserPassVersion, 0x00}); err != nil {
		return
	}

	cmd, host, port, err := ParseSOCKS5Request(br)
	if err != nil {
		_, _ = conn.Write(socks5ReplyPacket(socks5RepGeneralFailure))
		return
	}
	if cmd == socks5CmdUDPAssociate {
		f.handleUDPAssociate(conn, br, host, port)
		return
	}
	if cmd != socks5CmdConnect {
		_, _ = conn.Write(socks5ReplyPacket(socks5RepCommandUnsupported))
		return
	}

	target := net.JoinHostPort(host, strconv.Itoa(int(port)))
	if f.isDestinationBlocked(f.baseCtx, target) {
		_, _ = conn.Write(socks5ReplyPacket(socks5RepRuleNotAllowed))
		return
	}

	_ = conn.SetDeadline(time.Time{})

	dialCtx, cancel := context.WithTimeout(f.baseCtx, f.opts.DialTimeout)
	upConn, upReader, err := f.dialUpstreamConnect(dialCtx, target)
	cancel()
	if err != nil {
		_, _ = conn.Write(socks5ReplyPacket(socks5RepHostUnreachable))
		return
	}
	f.registerConn(upConn)
	defer func() {
		f.unregisterConn(upConn)
		_ = upConn.Close()
	}()

	if _, err := conn.Write(socks5ReplyPacket(socks5RepSuccess)); err != nil {
		return
	}

	var copyWG sync.WaitGroup
	copyWG.Add(2)
	go func() {
		defer copyWG.Done()
		defer closeWrite(upConn)
		_, _ = copyBuffered(upConn, br)
	}()
	go func() {
		defer copyWG.Done()
		defer closeWrite(conn)
		_, _ = copyBuffered(conn, upReader)
	}()
	copyWG.Wait()
}

func socks5ReplyPacket(rep byte) []byte {
	return []byte{socks5Version, rep, 0x00, socks5AtypIPv4, 0, 0, 0, 0, 0, 0}
}

func copyBuffered(dst io.Writer, src *bufio.Reader) (int64, error) {
	if src == nil {
		return 0, nil
	}
	buf := copyBufPool.Get().([]byte)
	defer copyBufPool.Put(buf)
	var total int64
	if src.Buffered() > 0 {
		n, err := io.CopyN(dst, src, int64(src.Buffered()))
		total += n
		if err != nil {
			return total, err
		}
	}
	n, err := io.CopyBuffer(dst, src, buf)
	return total + n, err
}
