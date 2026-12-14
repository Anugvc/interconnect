// Package identity manages a device's long-term Ed25519 keypair and its
// self-signed X.509 certificate. The certificate is the device's stable
// identity inside a trust group: peers TOFU-pin its SHA-256 fingerprint after a
// successful CPace handshake and thereafter authenticate it via mutual TLS.
//
// There is no certificate authority. Trust comes from the PAKE + pinning (see
// internal/auth/group), not from a chain, so these certs are deliberately
// self-signed and long-lived.
package identity

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"time"
)

// Identity is a device's keypair plus its self-signed certificate.
type Identity struct {
	Priv    ed25519.PrivateKey
	CertDER []byte
	Cert    *x509.Certificate
}

// certValidity is intentionally long: the cert is a stable identity, not a
// short-lived web cert. Rotation means re-pairing (a group epoch bump).
const certValidity = 10 * 365 * 24 * time.Hour

// Generate creates a new Ed25519 identity with a self-signed certificate whose
// CommonName is deviceID.
func Generate(deviceID string) (*Identity, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate ed25519 key: %w", err)
	}

	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, fmt.Errorf("generate serial: %w", err)
	}

	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: deviceID},
		NotBefore:             now.Add(-1 * time.Hour),
		NotAfter:              now.Add(certValidity),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, priv)
	if err != nil {
		return nil, fmt.Errorf("create certificate: %w", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, fmt.Errorf("parse certificate: %w", err)
	}
	return &Identity{Priv: priv, CertDER: der, Cert: cert}, nil
}

// Fingerprint returns the lowercase hex SHA-256 of the certificate DER. This is
// the value peers pin in the trust store.
func (i *Identity) Fingerprint() string {
	return Fingerprint(i.CertDER)
}

// Fingerprint returns the lowercase hex SHA-256 of a certificate's DER bytes.
func Fingerprint(certDER []byte) string {
	sum := sha256.Sum256(certDER)
	return hex.EncodeToString(sum[:])
}

// TLSCertificate adapts the identity for use as a tls.Certificate.
func (i *Identity) TLSCertificate() tls.Certificate {
	return tls.Certificate{
		Certificate: [][]byte{i.CertDER},
		PrivateKey:  i.Priv,
		Leaf:        i.Cert,
	}
}

// marshaled is the on-disk / in-secret-store JSON form.
type marshaled struct {
	Key  string `json:"key"`  // base64(PKCS#8 DER)
	Cert string `json:"cert"` // base64(certificate DER)
}

// Marshal serializes the identity (private key + cert) to bytes suitable for
// the secret store. The bytes contain the private key and MUST be kept secret.
func (i *Identity) Marshal() ([]byte, error) {
	keyDER, err := x509.MarshalPKCS8PrivateKey(i.Priv)
	if err != nil {
		return nil, fmt.Errorf("marshal private key: %w", err)
	}
	return json.Marshal(marshaled{
		Key:  base64.StdEncoding.EncodeToString(keyDER),
		Cert: base64.StdEncoding.EncodeToString(i.CertDER),
	})
}

// Unmarshal reconstructs an identity from Marshal output.
func Unmarshal(b []byte) (*Identity, error) {
	var m marshaled
	if err := json.Unmarshal(b, &m); err != nil {
		return nil, fmt.Errorf("unmarshal identity: %w", err)
	}
	keyDER, err := base64.StdEncoding.DecodeString(m.Key)
	if err != nil {
		return nil, fmt.Errorf("decode key: %w", err)
	}
	certDER, err := base64.StdEncoding.DecodeString(m.Cert)
	if err != nil {
		return nil, fmt.Errorf("decode cert: %w", err)
	}
	keyAny, err := x509.ParsePKCS8PrivateKey(keyDER)
	if err != nil {
		return nil, fmt.Errorf("parse private key: %w", err)
	}
	priv, ok := keyAny.(ed25519.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("identity key is %T, want ed25519.PrivateKey", keyAny)
	}
	cert, err := x509.ParseCertificate(certDER)
	if err != nil {
		return nil, fmt.Errorf("parse certificate: %w", err)
	}
	// Fail closed on a key/cert mismatch: surface a clear load-time error rather
	// than an opaque TLS handshake failure later.
	certPub, ok := cert.PublicKey.(ed25519.PublicKey)
	if !ok {
		return nil, fmt.Errorf("certificate public key is %T, want ed25519.PublicKey", cert.PublicKey)
	}
	if !certPub.Equal(priv.Public()) {
		return nil, fmt.Errorf("identity certificate public key does not match private key")
	}
	return &Identity{Priv: priv, CertDER: certDER, Cert: cert}, nil
}
