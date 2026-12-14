package transport

import "net"

// IsLANIP reports whether ip is a loopback, RFC 1918 / RFC 4193 private, or
// link-local unicast address — i.e. reachable only on the local network. Any
// other address (including public/internet addresses) returns false.
func IsLANIP(ip net.IP) bool {
	return ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast()
}

// IsLANAddr reports whether a "host:port" or bare host string resolves to a LAN
// IP literal. Non-literal hosts (names) return false — we never trust DNS here.
func IsLANAddr(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		host = addr
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return false
	}
	return IsLANIP(ip)
}

// lanListener wraps a net.Listener and drops any connection whose remote
// address is not a LAN address — defense in depth alongside binding to private
// interfaces. The daemon must never be reachable from the internet.
type lanListener struct {
	net.Listener
}

func (l lanListener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		if IsLANAddr(c.RemoteAddr().String()) {
			return c, nil
		}
		_ = c.Close() // reject non-LAN peers and keep accepting
	}
}

// LANListener returns a listener that only yields connections from LAN peers.
func LANListener(inner net.Listener) net.Listener {
	return lanListener{Listener: inner}
}
