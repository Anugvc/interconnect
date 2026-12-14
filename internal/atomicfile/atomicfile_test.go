package atomicfile

import (
	"os"
	"path/filepath"
	"testing"
)

func TestWriteFileAtomic(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "state.json")

	if err := WriteFile(p, []byte("v1"), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	if b, _ := os.ReadFile(p); string(b) != "v1" {
		t.Errorf("content = %q, want v1", b)
	}
	if fi, _ := os.Stat(p); fi.Mode().Perm() != 0o600 {
		t.Errorf("perm = %o, want 600", fi.Mode().Perm())
	}

	// Overwrite with different-length content.
	if err := WriteFile(p, []byte("v2-longer"), 0o600); err != nil {
		t.Fatalf("WriteFile overwrite: %v", err)
	}
	if b, _ := os.ReadFile(p); string(b) != "v2-longer" {
		t.Errorf("content = %q, want v2-longer", b)
	}

	// No leftover temp files in the directory.
	ents, _ := os.ReadDir(dir)
	if len(ents) != 1 {
		var names []string
		for _, e := range ents {
			names = append(names, e.Name())
		}
		t.Errorf("expected only the target file, got %v", names)
	}
}
