package pake

import (
	"bytes"
	"encoding/json"
	"errors"
	"testing"
)

// cb32 builds a 32-byte channel binding (the real exporter length) for tests.
func cb32(b byte) []byte { return bytes.Repeat([]byte{b}, 32) }

func run(t *testing.T, clientPW, serverPW string, clientCtx, serverCtx Context) (ckey, skey []byte, clientErr, serverErr error) {
	t.Helper()
	msg1, client, err := StartClient(clientPW, clientCtx)
	if err != nil {
		t.Fatalf("StartClient: %v", err)
	}
	srv, msg2, err := ServerExchange(serverPW, serverCtx, msg1)
	if err != nil {
		t.Fatalf("ServerExchange: %v", err)
	}
	msg3, ck, cerr := client.Finish(msg2)
	if cerr != nil {
		return nil, nil, cerr, nil
	}
	sk, serr := srv.Confirm(msg3)
	return ck, sk, nil, serr
}

func TestHandshakeSuccess(t *testing.T) {
	ctx := Context{Email: "admin@caplagroup.com", Epoch: 1, ChannelBinding: cb32('x')}
	ck, sk, cerr, serr := run(t, "corgi-castle-42", "corgi-castle-42", ctx, ctx)
	if cerr != nil || serr != nil {
		t.Fatalf("handshake errored: client=%v server=%v", cerr, serr)
	}
	if len(sk) != SessionKeyLen {
		t.Fatalf("session key len = %d, want %d", len(sk), SessionKeyLen)
	}
	if !bytes.Equal(ck, sk) {
		t.Fatal("client and server derived different session keys")
	}
}

func TestWrongPasswordRejected(t *testing.T) {
	ctx := Context{Email: "a@b.com", Epoch: 1, ChannelBinding: cb32('x')}
	_, _, cerr, _ := run(t, "right-password-1", "wrong-password-2", ctx, ctx)
	if !errors.Is(cerr, ErrConfirmationFailed) {
		t.Errorf("client error = %v, want ErrConfirmationFailed", cerr)
	}
}

func TestChannelBindingMismatchRejected(t *testing.T) {
	pw := "corgi-castle-42"
	cctx := Context{Email: "a@b.com", Epoch: 1, ChannelBinding: cb32('A')}
	sctx := Context{Email: "a@b.com", Epoch: 1, ChannelBinding: cb32('B')}
	_, _, cerr, _ := run(t, pw, pw, cctx, sctx)
	if !errors.Is(cerr, ErrConfirmationFailed) {
		t.Errorf("MITM (different channel binding) error = %v, want ErrConfirmationFailed", cerr)
	}
}

func TestEpochMismatchRejected(t *testing.T) {
	pw := "corgi-castle-42"
	cctx := Context{Email: "a@b.com", Epoch: 1, ChannelBinding: cb32('x')}
	sctx := Context{Email: "a@b.com", Epoch: 2, ChannelBinding: cb32('x')}
	_, _, cerr, _ := run(t, pw, pw, cctx, sctx)
	if !errors.Is(cerr, ErrConfirmationFailed) {
		t.Errorf("epoch mismatch error = %v, want ErrConfirmationFailed", cerr)
	}
}

func TestTamperedClientConfirmRejected(t *testing.T) {
	ctx := Context{Email: "a@b.com", Epoch: 1, ChannelBinding: cb32('x')}
	pw := "corgi-castle-42"
	msg1, client, err := StartClient(pw, ctx)
	if err != nil {
		t.Fatal(err)
	}
	srv, msg2, err := ServerExchange(pw, ctx, msg1)
	if err != nil {
		t.Fatal(err)
	}
	msg3, _, err := client.Finish(msg2)
	if err != nil {
		t.Fatalf("client.Finish: %v", err)
	}
	// Semantically tamper: produce a well-formed msg3 whose MAC is wrong, so the
	// hmac.Equal check (not JSON/base64 decoding) is what rejects it.
	var m3 wire3
	if err := json.Unmarshal(msg3, &m3); err != nil {
		t.Fatal(err)
	}
	m3.ClientConfirm[0] ^= 0xff
	bad, err := json.Marshal(m3)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := srv.Confirm(bad); !errors.Is(err, ErrConfirmationFailed) {
		t.Errorf("tampered msg3 Confirm err = %v, want ErrConfirmationFailed", err)
	}
}

func TestDistinctSessionsDifferentKeys(t *testing.T) {
	ctx := Context{Email: "a@b.com", Epoch: 1, ChannelBinding: cb32('x')}
	pw := "corgi-castle-42"
	_, k1, _, _ := run(t, pw, pw, ctx, ctx)
	_, k2, _, _ := run(t, pw, pw, ctx, ctx)
	if bytes.Equal(k1, k2) {
		t.Error("two independent handshakes produced identical session keys (randomness?)")
	}
}

func TestRejectsMissingChannelBinding(t *testing.T) {
	for _, cb := range [][]byte{nil, {}, bytes.Repeat([]byte{1}, MinChannelBindingLen-1)} {
		ctx := Context{Email: "a@b.com", Epoch: 1, ChannelBinding: cb}
		if _, _, err := StartClient("corgi-castle-42", ctx); !errors.Is(err, ErrNoChannelBinding) {
			t.Errorf("StartClient(len=%d) err = %v, want ErrNoChannelBinding", len(cb), err)
		}
		if _, _, err := ServerExchange("corgi-castle-42", ctx, []byte("msg1")); !errors.Is(err, ErrNoChannelBinding) {
			t.Errorf("ServerExchange(len=%d) err = %v, want ErrNoChannelBinding", len(cb), err)
		}
	}
}

func TestPasswordNormalizationInteroperates(t *testing.T) {
	ctx := Context{Email: "a@b.com", Epoch: 1, ChannelBinding: cb32('x')}
	nfc := "caf\u00e9-pw"  // composed e-acute (U+00E9), NFC form
	nfd := "cafe\u0301-pw" // e + combining acute (U+0301), NFD form
	// Different byte sequences, same NFC form: both sides normalize internally.
	ck, sk, cerr, serr := run(t, nfc, nfd, ctx, ctx)
	if cerr != nil || serr != nil {
		t.Fatalf("NFC/NFD forms failed to interoperate: client=%v server=%v", cerr, serr)
	}
	if !bytes.Equal(ck, sk) {
		t.Fatal("NFC/NFD normalization produced different keys")
	}
}
