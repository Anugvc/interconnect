package identity

import (
	"bytes"
	"crypto/ed25519"
	"testing"
)

func TestGenerateAndFingerprint(t *testing.T) {
	id, err := Generate("device-abc")
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	if id.Cert.Subject.CommonName != "device-abc" {
		t.Errorf("CommonName = %q, want device-abc", id.Cert.Subject.CommonName)
	}
	fp := id.Fingerprint()
	if len(fp) != 64 {
		t.Errorf("fingerprint length = %d, want 64 hex chars", len(fp))
	}

	// Two identities must differ.
	id2, err := Generate("device-abc")
	if err != nil {
		t.Fatalf("Generate 2: %v", err)
	}
	if id.Fingerprint() == id2.Fingerprint() {
		t.Error("two generated identities share a fingerprint")
	}
}

func TestSelfSigned(t *testing.T) {
	id, err := Generate("d")
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	// The cert must verify under its own public key (self-signed). We check the
	// signature directly rather than via CheckSignatureFrom, which would impose
	// CA semantics we deliberately don't use (trust comes from PAKE + pinning).
	if err := id.Cert.CheckSignature(id.Cert.SignatureAlgorithm, id.Cert.RawTBSCertificate, id.Cert.Signature); err != nil {
		t.Errorf("cert is not validly self-signed: %v", err)
	}
	pub, ok := id.Cert.PublicKey.(ed25519.PublicKey)
	if !ok {
		t.Fatalf("cert public key is %T, want ed25519.PublicKey", id.Cert.PublicKey)
	}
	if !bytes.Equal(pub, id.Priv.Public().(ed25519.PublicKey)) {
		t.Error("cert public key does not match private key")
	}
}

func TestMarshalRoundTrip(t *testing.T) {
	id, err := Generate("round-trip")
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	b, err := id.Marshal()
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	got, err := Unmarshal(b)
	if err != nil {
		t.Fatalf("Unmarshal: %v", err)
	}
	if got.Fingerprint() != id.Fingerprint() {
		t.Error("fingerprint changed across marshal round-trip")
	}
	if !got.Priv.Equal(id.Priv) {
		t.Error("private key changed across marshal round-trip")
	}
}

func TestTLSCertificateUsable(t *testing.T) {
	id, err := Generate("tls")
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	c := id.TLSCertificate()
	if len(c.Certificate) != 1 || !bytes.Equal(c.Certificate[0], id.CertDER) {
		t.Error("TLSCertificate did not carry the cert DER")
	}
	if c.Leaf == nil {
		t.Error("TLSCertificate Leaf is nil")
	}
}
