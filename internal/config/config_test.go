package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestDirAndDeviceID(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", tmp)

	dir, err := Dir()
	if err != nil {
		t.Fatalf("Dir: %v", err)
	}
	want := filepath.Join(tmp, "interconnect")
	if dir != want {
		t.Errorf("Dir = %q, want %q", dir, want)
	}
	fi, err := os.Stat(dir)
	if err != nil {
		t.Fatalf("stat: %v", err)
	}
	if perm := fi.Mode().Perm(); perm != 0o700 {
		t.Errorf("config dir perm = %o, want 700", perm)
	}

	id1, err := DeviceID(dir)
	if err != nil {
		t.Fatalf("DeviceID: %v", err)
	}
	if len(id1) != 32 {
		t.Errorf("device id length = %d, want 32", len(id1))
	}
	id2, err := DeviceID(dir)
	if err != nil {
		t.Fatalf("DeviceID 2: %v", err)
	}
	if id1 != id2 {
		t.Errorf("device id not stable: %q vs %q", id1, id2)
	}
}
