package tlsinterceptor

import (
	"bytes"
	"errors"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
)

// maxProxyLine is the longest PROXY protocol v1 line allowed by the spec, CRLF included.
const maxProxyLine = 107

// readProxyHeader reads an optional PROXY protocol v1 line at the start of conn.
// It returns the visitor address (conn's own address when there is no line) and a
// reader positioned on the first TLS byte.
//
// The line is honoured only when the peer is local or on a private network (the
// Nginx relay), so an outside client cannot forge its address.
func readProxyHeader(conn net.Conn) (net.Addr, io.Reader, error) {
	addr := conn.RemoteAddr()
	if !IsLocalAddr(addr.String()) {
		return addr, conn, nil
	}

	// A TLS record starts with 0x16, so these 5 bytes are never ambiguous.
	line := make([]byte, 5, maxProxyLine)
	if _, err := io.ReadFull(conn, line); err != nil {
		return nil, nil, err
	}
	if string(line) != "PROXY" {
		return addr, io.MultiReader(bytes.NewReader(line), conn), nil
	}

	// Read byte by byte so that no TLS data is consumed.
	b := make([]byte, 1)
	for !bytes.HasSuffix(line, []byte("\r\n")) {
		if len(line) == maxProxyLine {
			return nil, nil, errors.New("PROXY header too long")
		}
		if _, err := io.ReadFull(conn, b); err != nil {
			return nil, nil, err
		}
		line = append(line, b[0])
	}

	// PROXY TCP4|TCP6 <source> <destination> <source port> <destination port>
	f := strings.Fields(string(line))
	if len(f) >= 2 && f[1] == "UNKNOWN" {
		return addr, conn, nil
	}
	if len(f) != 6 || (f[1] != "TCP4" && f[1] != "TCP6") {
		return nil, nil, errors.New("malformed PROXY header")
	}
	ip, err := netip.ParseAddr(f[2])
	if err != nil {
		return nil, nil, err
	}
	port, err := strconv.ParseUint(f[4], 10, 16)
	if err != nil {
		return nil, nil, err
	}
	return net.TCPAddrFromAddrPort(netip.AddrPortFrom(ip, uint16(port))), conn, nil
}

// IsLocalAddr reports whether an "ip:port" address is loopback or private.
func IsLocalAddr(hostport string) bool {
	ap, err := netip.ParseAddrPort(hostport)
	if err != nil {
		return false
	}
	ip := ap.Addr().Unmap()
	return ip.IsLoopback() || ip.IsPrivate()
}
