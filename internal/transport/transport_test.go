package transport_test

import (
	"bytes"
	"net"
	"testing"

	"github.com/caplagroup/interconnect/internal/transport"
)

func TestIsLANIP(t *testing.T) {
	cases := []struct {
		ip   string
		want bool
	}{
		{"127.0.0.1", true},
		{"10.0.0.5", true},
		{"192.168.1.20", true},
		{"172.16.5.4", true},
		{"172.31.255.255", true},
		{"169.254.1.1", true},
		{"::1", true},
		{"fe80::1", true},
		{"fd00::1", true},
		{"8.8.8.8", false},
		{"1.1.1.1", false},
		{"172.32.0.1", false},  // just outside RFC1918
		{"100.64.0.1", false},  // CGNAT, treated as non-LAN
		{"203.0.113.7", false}, // public
	}
	for _, c := range cases {
		ip := net.ParseIP(c.ip)
		if ip == nil {
			t.Fatalf("bad test ip %s", c.ip)
		}
		if got := transport.IsLANIP(ip); got != c.want {
			t.Errorf("IsLANIP(%s) = %v, want %v", c.ip, got, c.want)
		}
	}
}

func TestIsLANAddr(t *testing.T) {
	if !transport.IsLANAddr("192.168.1.1:53317") {
		t.Error("LAN host:port should be LAN")
	}
	if transport.IsLANAddr("8.8.8.8:443") {
		t.Error("public host:port should not be LAN")
	}
	if transport.IsLANAddr("example.com:443") {
		t.Error("DNS name should not be treated as LAN (no DNS trust)")
	}
}

func TestFrameRoundTrip(t *testing.T) {
	var buf bytes.Buffer
	payload := []byte("hello frame \x00\x01\x02")
	if err := transport.WriteFrame(&buf, payload); err != nil {
		t.Fatalf("WriteFrame: %v", err)
	}
	got, err := transport.ReadFrame(&buf)
	if err != nil {
		t.Fatalf("ReadFrame: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Errorf("ReadFrame = %q, want %q", got, payload)
	}
}

func TestFrameTooLarge(t *testing.T) {
	var buf bytes.Buffer
	if err := transport.WriteFrame(&buf, make([]byte, transport.MaxFrameSize+1)); err != transport.ErrFrameTooLarge {
		t.Errorf("WriteFrame oversize err = %v, want ErrFrameTooLarge", err)
	}
}
