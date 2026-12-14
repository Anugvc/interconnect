// Package transport provides the mutual-TLS layer for the trust group and the
// LAN-only binding guard.
//
// Trust comes from the PAKE + TOFU pinning, NOT from a certificate authority, so
// TLS here never does chain validation: the server requires (but does not
// CA-verify) a client cert and captures it; the client pins the server cert by
// fingerprint. The PAKE is then bound to the exact TLS channel via the RFC 5705
// exporter (ChannelBinding), so a MITM with a different channel fails the PAKE.
package transport

import (
	"crypto/tls"
	"errors"
	"fmt"

	"github.com/caplagroup/interconnect/internal/auth/group"
	"github.com/caplagroup/interconnect/internal/auth/identity"
)

// channelBindingLabel is the RFC 5705 exporter label binding the PAKE to the
// TLS channel (RFC 9266 style).
const channelBindingLabel = "EXPORTER-interconnect-pake-v1"

// ServerTLSConfig presents id and requires a client certificate, but does NOT
// validate it against a CA — authorization is done by fingerprint at the
// application layer (pairing endpoint) or by the TOFU store (other endpoints).
func ServerTLSConfig(id *identity.Identity) *tls.Config {
	return &tls.Config{
		Certificates: []tls.Certificate{id.TLSCertificate()},
		ClientAuth:   tls.RequireAnyClientCert,
		MinVersion:   tls.VersionTLS13, // required for the exporter channel binding
	}
}

// PinnedClientTLSConfig dials a peer presenting id. If expectedFingerprint is
// non-empty the server cert must match it (steady state); if empty, any server
// cert is accepted and captured for the bootstrap PAKE to authenticate.
//
// InsecureSkipVerify disables CA chain validation deliberately: there is no CA.
// VerifyConnection still runs and enforces the fingerprint pin.
func PinnedClientTLSConfig(id *identity.Identity, expectedFingerprint string) *tls.Config {
	return &tls.Config{
		Certificates:       []tls.Certificate{id.TLSCertificate()},
		InsecureSkipVerify: true, //nolint:gosec // no CA by design; pinned in VerifyConnection
		MinVersion:         tls.VersionTLS13,
		VerifyConnection: func(cs tls.ConnectionState) error {
			if expectedFingerprint == "" {
				return nil // pairing/bootstrap: trust established by the PAKE
			}
			fp, err := PeerFingerprint(&cs)
			if err != nil {
				return err
			}
			if fp != expectedFingerprint {
				return fmt.Errorf("server fingerprint %s does not match pinned %s", fp, expectedFingerprint)
			}
			return nil
		},
	}
}

// PeerFingerprint returns the hex SHA-256 fingerprint of the peer's leaf cert.
func PeerFingerprint(cs *tls.ConnectionState) (string, error) {
	if len(cs.PeerCertificates) == 0 {
		return "", errors.New("no peer certificate presented")
	}
	return identity.Fingerprint(cs.PeerCertificates[0].Raw), nil
}

// ChannelBinding returns 32 bytes of RFC 5705 exporter material that uniquely
// identifies this TLS channel. Both peers derive the same value; a MITM cannot.
func ChannelBinding(cs *tls.ConnectionState) ([]byte, error) {
	return cs.ExportKeyingMaterial(channelBindingLabel, nil, 32)
}

// AuthorizePeer enforces, at the application layer, that the connected peer is
// pinned in the trust store. Use this to gate every endpoint EXCEPT the pairing
// (PAKE) endpoint, which by definition runs before pinning.
func AuthorizePeer(cs *tls.ConnectionState, store *group.Store) (*group.Peer, error) {
	fp, err := PeerFingerprint(cs)
	if err != nil {
		return nil, err
	}
	p, ok := store.Trusted(fp)
	if !ok {
		return nil, group.ErrNotTrusted
	}
	return p, nil
}
