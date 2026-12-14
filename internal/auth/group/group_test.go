package group

import (
	"errors"
	"testing"
)

func TestPinTrustRevoke(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if s.Epoch() != 1 {
		t.Errorf("fresh epoch = %d, want 1", s.Epoch())
	}

	if err := s.Pin(Peer{DeviceID: "dev1", Fingerprint: "fp1", Name: "Laptop"}); err != nil {
		t.Fatalf("Pin: %v", err)
	}
	if _, ok := s.Trusted("fp1"); !ok {
		t.Error("pinned peer not trusted")
	}
	if _, ok := s.Trusted("unknown"); ok {
		t.Error("unknown fingerprint reported trusted")
	}

	// Input control defaults OFF and is decoupled from membership.
	if s.InputControlAllowed("fp1") {
		t.Error("input control should default to false")
	}
	if err := s.SetInputControl("fp1", true); err != nil {
		t.Fatal(err)
	}
	if !s.InputControlAllowed("fp1") {
		t.Error("input control not granted after SetInputControl(true)")
	}

	if err := s.Revoke("fp1"); err != nil {
		t.Fatalf("Revoke: %v", err)
	}
	if _, ok := s.Trusted("fp1"); ok {
		t.Error("peer still trusted after revoke")
	}
	if err := s.Revoke("fp1"); !errors.Is(err, ErrNotTrusted) {
		t.Errorf("double revoke err = %v, want ErrNotTrusted", err)
	}
	if err := s.Pin(Peer{Fingerprint: ""}); err == nil {
		t.Error("pinning empty fingerprint should error")
	}
}

func TestEpochBumpClearsPins(t *testing.T) {
	dir := t.TempDir()
	s, _ := Open(dir)
	_ = s.Pin(Peer{DeviceID: "d", Fingerprint: "fpX"})
	newEpoch, err := s.BumpEpoch()
	if err != nil {
		t.Fatalf("BumpEpoch: %v", err)
	}
	if newEpoch != 2 {
		t.Errorf("epoch after bump = %d, want 2", newEpoch)
	}
	if _, ok := s.Trusted("fpX"); ok {
		t.Error("pins not cleared after epoch bump")
	}
}

func TestPersistence(t *testing.T) {
	dir := t.TempDir()
	s, _ := Open(dir)
	_ = s.Pin(Peer{DeviceID: "d", Fingerprint: "fpA", InputControlAllowed: true})
	_, _ = s.BumpEpoch() // -> epoch 2, clears fpA
	_ = s.Pin(Peer{DeviceID: "e", Fingerprint: "fpB"})

	s2, err := Open(dir)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	if s2.Epoch() != 2 {
		t.Errorf("reopened epoch = %d, want 2", s2.Epoch())
	}
	if _, ok := s2.Trusted("fpB"); !ok {
		t.Error("fpB not persisted")
	}
	if _, ok := s2.Trusted("fpA"); ok {
		t.Error("fpA should have been cleared by the epoch bump")
	}
}
