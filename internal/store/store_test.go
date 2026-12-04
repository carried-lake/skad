package store_test

import (
	"path/filepath"
	"testing"

	"github.com/fabian/api-noticias-y-cves/internal/store"
)

func TestDefaultPathUsaXDGDataHome(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("XDG_DATA_HOME", dir)

	got, err := store.DefaultPath()
	if err != nil {
		t.Fatalf("DefaultPath: %v", err)
	}
	want := filepath.Join(dir, "api-noticias-y-cves", "scans.db")
	if got != want {
		t.Fatalf("ruta = %q, quiero %q", got, want)
	}
}

func TestDefaultPathCaeAlHome(t *testing.T) {
	home := t.TempDir()
	t.Setenv("XDG_DATA_HOME", "")
	t.Setenv("HOME", home)

	got, err := store.DefaultPath()
	if err != nil {
		t.Fatalf("DefaultPath: %v", err)
	}
	want := filepath.Join(home, ".local", "share", "api-noticias-y-cves", "scans.db")
	if got != want {
		t.Fatalf("ruta = %q, quiero %q", got, want)
	}
}
