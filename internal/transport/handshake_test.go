package transport_test

import (
	"bytes"
	"crypto/tls"
	"net"
	"testing"

	"github.com/caplagroup/interconnect/internal/auth/group"
	"github.com/caplagroup/interconnect/internal/auth/identity"
	"github.com/caplagroup/interconnect/internal/auth/pake"
	"github.com/caplagroup/interconnect/internal/transport"
)

const testEmail = "admin@caplagroup.com"

type serverResult struct {
	key      []byte
	cb       []byte
	clientFP string
	err      error
}

// doHandshake runs a full TLS 1.3 + channel-bound CPace handshake over loopback
// and returns whether the client succeeded plus both trust stores.
func doHandshake(t *testing.T, clientPW, serverPW string) (clientErr error, clientKey, clientCB []byte, srv serverResult, serverStore, clientStore *group.Store) {
	t.Helper()
	serverID, err := identity.Generate("server-dev")
	if err != nil {
		t.Fatal(err)
	}
	clientID, err := identity.Generate("client-dev")
	if err != nil {
		t.Fatal(err)
	}
	serverStore, _ = group.Open(t.TempDir())
	clientStore, _ = group.Open(t.TempDir())

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ln = transport.LANListener(ln)
	defer ln.Close()

	srvCh := make(chan serverResult, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			srvCh <- serverResult{err: err}
			return
		}
		defer conn.Close()
		tconn := tls.Server(conn, transport.ServerTLSConfig(serverID))
		if err := tconn.Handshake(); err != nil {
			srvCh <- serverResult{err: err}
			return
		}
		cs := tconn.ConnectionState()
		cb, err := transport.ChannelBinding(&cs)
		if err != nil {
			srvCh <- serverResult{err: err}
			return
		}
		clientFP, err := transport.PeerFingerprint(&cs)
		if err != nil {
			srvCh <- serverResult{err: err}
			return
		}
		msg1, err := transport.ReadFrame(tconn)
		if err != nil {
			srvCh <- serverResult{err: err}
			return
		}
		s, msg2, err := pake.ServerExchange(serverPW, pake.Context{Email: testEmail, Epoch: serverStore.Epoch(), ChannelBinding: cb}, msg1)
		if err != nil {
			srvCh <- serverResult{err: err}
			return
		}
		if err := transport.WriteFrame(tconn, msg2); err != nil {
			srvCh <- serverResult{err: err}
			return
		}
		msg3, err := transport.ReadFrame(tconn)
		if err != nil {
			srvCh <- serverResult{cb: cb, clientFP: clientFP, err: err}
			return
		}
		key, err := s.Confirm(msg3)
		if err == nil {
			_ = serverStore.Pin(group.Peer{DeviceID: "client", Fingerprint: clientFP})
		}
		srvCh <- serverResult{key: key, cb: cb, clientFP: clientFP, err: err}
	}()

	raw, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	tconn := tls.Client(raw, transport.PinnedClientTLSConfig(clientID, "")) // pairing mode
	if err := tconn.Handshake(); err != nil {
		t.Fatalf("client handshake: %v", err)
	}
	cs := tconn.ConnectionState()
	clientCB, err = transport.ChannelBinding(&cs)
	if err != nil {
		t.Fatal(err)
	}
	serverFP, err := transport.PeerFingerprint(&cs)
	if err != nil {
		t.Fatal(err)
	}
	msg1, client, err := pake.StartClient(clientPW, pake.Context{Email: testEmail, Epoch: clientStore.Epoch(), ChannelBinding: clientCB})
	if err != nil {
		t.Fatal(err)
	}
	if err := transport.WriteFrame(tconn, msg1); err != nil {
		t.Fatal(err)
	}
	msg2, err := transport.ReadFrame(tconn)
	if err != nil {
		t.Fatal(err)
	}
	msg3, key, cerr := client.Finish(msg2)
	if cerr == nil {
		if err := transport.WriteFrame(tconn, msg3); err != nil {
			t.Fatal(err)
		}
		_ = clientStore.Pin(group.Peer{DeviceID: "server", Fingerprint: serverFP})
	} else {
		tconn.Close() // abort; server's ReadFrame(msg3) then fails and it pins nothing
	}

	srv = <-srvCh
	return cerr, key, clientCB, srv, serverStore, clientStore
}

func TestEndToEndHandshakeSuccess(t *testing.T) {
	cerr, clientKey, clientCB, srv, serverStore, clientStore := doHandshake(t, "corgi-castle-42", "corgi-castle-42")
	if cerr != nil {
		t.Fatalf("client confirmation failed: %v", cerr)
	}
	if srv.err != nil {
		t.Fatalf("server confirmation failed: %v", srv.err)
	}
	if !bytes.Equal(clientKey, srv.key) {
		t.Fatal("client and server derived different session keys")
	}
	if !bytes.Equal(clientCB, srv.cb) {
		t.Fatal("channel bindings differ across the same TLS connection")
	}
	if len(serverStore.Peers()) != 1 {
		t.Errorf("server pinned %d peers, want 1", len(serverStore.Peers()))
	}
	if len(clientStore.Peers()) != 1 {
		t.Errorf("client pinned %d peers, want 1", len(clientStore.Peers()))
	}
}

func TestEndToEndWrongPasswordRejected(t *testing.T) {
	cerr, _, _, srv, serverStore, clientStore := doHandshake(t, "corgi-castle-42", "totally-different-pw")
	if cerr == nil {
		t.Fatal("client accepted a handshake with the wrong server password")
	}
	if srv.err == nil {
		t.Error("server should not have confirmed with the wrong password")
	}
	if len(serverStore.Peers()) != 0 || len(clientStore.Peers()) != 0 {
		t.Errorf("nothing should be pinned on failure: server=%d client=%d",
			len(serverStore.Peers()), len(clientStore.Peers()))
	}
}

func TestPinnedClientRejectsWrongFingerprint(t *testing.T) {
	serverID, _ := identity.Generate("server")
	clientID, _ := identity.Generate("client")

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		tc := tls.Server(conn, transport.ServerTLSConfig(serverID))
		_ = tc.Handshake() // expected to fail once the client aborts
		tc.Close()
	}()

	raw, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	tconn := tls.Client(raw, transport.PinnedClientTLSConfig(clientID, "0000000000000000000000000000000000000000000000000000000000000000"))
	if err := tconn.Handshake(); err == nil {
		t.Error("client accepted a server whose fingerprint did not match the pin")
	}
}
