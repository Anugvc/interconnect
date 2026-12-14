// Package pake implements the trust-group handshake: a balanced CPace PAKE
// (filippo.io/cpace, ristretto255) followed by an explicit HMAC key-confirmation.
//
// CPace establishes a shared key from the password WITHOUT revealing it and
// without letting an eavesdropper brute-force it offline. Crucially, CPace does
// NOT return an error when the passwords differ — both sides simply derive
// different keys — so the key-confirmation step here is mandatory: it is what
// actually detects a wrong password or a MITM and gates trust.
//
// The handshake is transport-agnostic: it produces/consumes opaque byte
// messages. Callers bind it to their TLS channel by passing the TLS exporter
// value (RFC 9266 channel binding) as Context.ChannelBinding; a MITM on a
// different TLS channel then gets a different binding and fails confirmation.
//
// NOTE (for the security-review gate): filippo.io/cpace implements
// draft-haase-cpace-01 (2021, unaudited), not the final CFRG CPace. Before GA
// this should be revisited — an RFC-aligned implementation with injectable
// randomness (for deterministic Go<->Kotlin golden vectors) and a focused audit.
package pake

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"

	"filippo.io/cpace"
	"golang.org/x/crypto/hkdf"
	"golang.org/x/text/unicode/norm"
)

// SessionKeyLen is the length of the derived session key in bytes.
const SessionKeyLen = 32

// MinChannelBindingLen is the minimum acceptable TLS channel-binding length.
// transport.ChannelBinding produces 32 bytes (RFC 5705 exporter). A nil/empty
// binding would silently disable the PAKE's only MITM defense, so the entry
// points refuse to run without one — failing closed rather than open.
const MinChannelBindingLen = 32

// ErrNoChannelBinding is returned when a handshake is attempted without a TLS
// channel binding.
var ErrNoChannelBinding = errors.New("pake: TLS channel binding is required (refusing to run without MITM protection)")

// ErrConfirmationFailed means the peer could not prove it holds the same
// password over the same channel: a wrong password, a context/epoch mismatch,
// or a MITM. Trust MUST NOT be granted.
var ErrConfirmationFailed = errors.New("pake key confirmation failed (wrong password, group mismatch, or MITM)")

const (
	idClient    = "interconnect-client"
	idServer    = "interconnect-server"
	domainTag   = "interconnect-pake/v1"
	confirmInfo = "interconnect-pake/v1 confirm"
	sessionInfo = "interconnect-pake/v1 session"
)

// Context is the non-secret data both peers must agree on for the handshake to
// succeed. It binds the group (email, epoch) and, when set, the TLS channel.
type Context struct {
	Email          string // normalized (see auth.NormalizeEmail)
	Epoch          uint64
	ChannelBinding []byte // TLS exporter value; production callers MUST set this (>= MinChannelBindingLen)
}

func (c Context) cpaceContext() *cpace.ContextInfo {
	h := sha256.New()
	h.Write([]byte(domainTag))
	h.Write([]byte{0})
	var epoch [8]byte
	binary.BigEndian.PutUint64(epoch[:], c.Epoch)
	h.Write(epoch[:])
	emailHash := sha256.Sum256([]byte("email:" + c.Email))
	h.Write(emailHash[:])
	h.Write(c.ChannelBinding)
	return cpace.NewContextInfo(idClient, idServer, h.Sum(nil))
}

// ---- wire messages ----

type wire2 struct {
	MsgB          []byte `json:"b"`
	ServerConfirm []byte `json:"sc"`
}

type wire3 struct {
	ClientConfirm []byte `json:"cc"`
}

// ---- client side ----

// Client holds in-progress initiator state between Start and Finish.
type Client struct {
	state *cpace.State
	msgA  []byte
}

// StartClient begins the handshake. password must already be normalized. It
// returns msg1 to send to the peer and a Client to process the response.
func StartClient(password string, ctx Context) (msg1 []byte, c *Client, err error) {
	if len(ctx.ChannelBinding) < MinChannelBindingLen {
		return nil, nil, ErrNoChannelBinding
	}
	password = norm.NFC.String(password) // normalize here too, never trust the caller
	msgA, state, err := cpace.Start(password, ctx.cpaceContext())
	if err != nil {
		return nil, nil, fmt.Errorf("cpace start: %w", err)
	}
	return msgA, &Client{state: state, msgA: msgA}, nil
}

// Finish processes the server's msg2, verifies the server's confirmation, and
// returns msg3 (to send back) plus the agreed session key. A confirmation
// failure here means the server does not hold the same password/channel.
func (c *Client) Finish(msg2 []byte) (msg3 []byte, sessionKey []byte, err error) {
	var m2 wire2
	if err := json.Unmarshal(msg2, &m2); err != nil {
		return nil, nil, fmt.Errorf("decode msg2: %w", err)
	}
	key, err := c.state.Finish(m2.MsgB)
	if err != nil {
		return nil, nil, fmt.Errorf("cpace finish: %w", err)
	}
	kc := derive(key, confirmInfo)
	sk := derive(key, sessionInfo)

	if !hmac.Equal(m2.ServerConfirm, confirmMAC(kc, "server", c.msgA, m2.MsgB)) {
		return nil, nil, ErrConfirmationFailed
	}
	cc := confirmMAC(kc, "client", c.msgA, m2.MsgB)
	out, err := json.Marshal(wire3{ClientConfirm: cc})
	if err != nil {
		return nil, nil, err
	}
	return out, sk, nil
}

// ---- server side ----

// Server holds in-progress responder state between Exchange and Confirm.
type Server struct {
	kc   []byte
	sk   []byte
	msgA []byte
	msgB []byte
}

// ServerExchange processes the client's msg1 and returns the Server state plus
// msg2 to send back. password must already be normalized.
func ServerExchange(password string, ctx Context, msg1 []byte) (s *Server, msg2 []byte, err error) {
	if len(ctx.ChannelBinding) < MinChannelBindingLen {
		return nil, nil, ErrNoChannelBinding
	}
	password = norm.NFC.String(password) // normalize here too, never trust the caller
	msgB, key, err := cpace.Exchange(password, ctx.cpaceContext(), msg1)
	if err != nil {
		return nil, nil, fmt.Errorf("cpace exchange: %w", err)
	}
	kc := derive(key, confirmInfo)
	sk := derive(key, sessionInfo)
	out, err := json.Marshal(wire2{MsgB: msgB, ServerConfirm: confirmMAC(kc, "server", msg1, msgB)})
	if err != nil {
		return nil, nil, err
	}
	return &Server{kc: kc, sk: sk, msgA: msg1, msgB: msgB}, out, nil
}

// Confirm verifies the client's msg3 and returns the agreed session key. A
// confirmation failure means the client does not hold the same password/channel.
func (s *Server) Confirm(msg3 []byte) (sessionKey []byte, err error) {
	var m3 wire3
	if err := json.Unmarshal(msg3, &m3); err != nil {
		return nil, fmt.Errorf("decode msg3: %w", err)
	}
	if !hmac.Equal(m3.ClientConfirm, confirmMAC(s.kc, "client", s.msgA, s.msgB)) {
		return nil, ErrConfirmationFailed
	}
	return s.sk, nil
}

// ---- helpers ----

func derive(key []byte, info string) []byte {
	r := hkdf.Expand(sha256.New, key, []byte(info))
	out := make([]byte, SessionKeyLen)
	if _, err := io.ReadFull(r, out); err != nil {
		panic("hkdf expand: " + err.Error()) // sha256 HKDF never fails for 32 bytes
	}
	return out
}

func confirmMAC(kcKey []byte, role string, msgA, msgB []byte) []byte {
	m := hmac.New(sha256.New, kcKey)
	m.Write([]byte(domainTag))
	m.Write([]byte{0})
	m.Write([]byte(role))
	m.Write([]byte{0})
	writeLP(m, msgA)
	writeLP(m, msgB)
	return m.Sum(nil)
}

func writeLP(w io.Writer, b []byte) {
	var l [4]byte
	binary.BigEndian.PutUint32(l[:], uint32(len(b)))
	_, _ = w.Write(l[:])
	_, _ = w.Write(b)
}
