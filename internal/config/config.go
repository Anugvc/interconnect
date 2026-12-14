// Package config resolves per-user paths and the stable device identifier.
package config

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/caplagroup/interconnect/internal/atomicfile"
)

const appName = "interconnect"

// Dir returns the per-user config directory (e.g. ~/.config/interconnect),
// creating it with 0700 permissions if necessary.
func Dir() (string, error) {
	base, err := os.UserConfigDir()
	if err != nil {
		return "", fmt.Errorf("resolve user config dir: %w", err)
	}
	dir := filepath.Join(base, appName)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", fmt.Errorf("create config dir: %w", err)
	}
	return dir, nil
}

// DeviceID returns a stable random 128-bit device id (32 hex chars), generating
// and persisting it under dir on first use. The id is non-secret; it labels the
// device in mDNS and as a certificate CommonName.
func DeviceID(dir string) (string, error) {
	p := filepath.Join(dir, "device_id")
	if b, err := os.ReadFile(p); err == nil {
		if id := strings.TrimSpace(string(b)); len(id) == 32 {
			return id, nil
		}
	}
	buf := make([]byte, 16)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("generate device id: %w", err)
	}
	id := hex.EncodeToString(buf)
	if err := atomicfile.WriteFile(p, []byte(id), 0o600); err != nil {
		return "", fmt.Errorf("persist device id: %w", err)
	}
	return id, nil
}
