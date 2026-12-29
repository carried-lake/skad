package store_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/fabian/skad/internal/store"
)

func TestDefaultPathUsaXDGDataHome(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("XDG_DATA_HOME", dir)

	got, err := store.DefaultPath()
	if err != nil {
		t.Fatalf("DefaultPath: %v", err)
	}
	want := filepath.Join(dir, "skad", "scans.db")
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
	want := filepath.Join(home, ".local", "share", "skad", "scans.db")
	if got != want {
		t.Fatalf("ruta = %q, quiero %q", got, want)
	}
}

func TestDefaultPathUsaHistorialViejoSiExiste(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("XDG_DATA_HOME", dir)
	legacyDir := filepath.Join(dir, "api-noticias-y-cves")
	if err := os.MkdirAll(legacyDir, 0o755); err != nil {
		t.Fatalf("mkdir legacy: %v", err)
	}
	legacy := filepath.Join(legacyDir, "scans.db")
	if err := os.WriteFile(legacy, []byte("historial"), 0o644); err != nil {
		t.Fatalf("crear historial viejo: %v", err)
	}

	got, err := store.DefaultPath()
	if err != nil {
		t.Fatalf("DefaultPath: %v", err)
	}
	if got != legacy {
		t.Fatalf("ruta = %q, quiero %q", got, legacy)
	}
}

func TestDefaultPathNuevoVacioAdoptaHeredadoPoblado(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("XDG_DATA_HOME", dir)
	legacyDir := filepath.Join(dir, "api-noticias-y-cves")
	if err := os.MkdirAll(legacyDir, 0o755); err != nil {
		t.Fatalf("mkdir legacy: %v", err)
	}
	legacy := filepath.Join(legacyDir, "scans.db")
	if err := os.WriteFile(legacy, []byte("viejo"), 0o644); err != nil {
		t.Fatalf("crear historial viejo: %v", err)
	}
	nuevoDir := filepath.Join(dir, "skad")
	if err := os.MkdirAll(nuevoDir, 0o755); err != nil {
		t.Fatalf("mkdir nuevo: %v", err)
	}
	nuevo := filepath.Join(nuevoDir, "scans.db")
	if err := os.WriteFile(nuevo, nil, 0o644); err != nil {
		t.Fatalf("crear historial nuevo vacío: %v", err)
	}

	got, err := store.DefaultPath()
	if err != nil {
		t.Fatalf("DefaultPath: %v", err)
	}
	if got != legacy {
		t.Fatalf("ruta = %q, quiero %q", got, legacy)
	}
}

func TestDefaultPathHeredadoNoRegularSeIgnora(t *testing.T) {
	for _, nuevoVacio := range []bool{false, true} {
		name := "nuevo ausente"
		if nuevoVacio {
			name = "nuevo vacío"
		}
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			t.Setenv("XDG_DATA_HOME", dir)
			legacy := filepath.Join(dir, "api-noticias-y-cves", "scans.db")
			if err := os.MkdirAll(legacy, 0o755); err != nil {
				t.Fatalf("crear heredado no regular: %v", err)
			}
			nuevo := filepath.Join(dir, "skad", "scans.db")
			if nuevoVacio {
				if err := os.MkdirAll(filepath.Dir(nuevo), 0o755); err != nil {
					t.Fatalf("mkdir nuevo: %v", err)
				}
				if err := os.WriteFile(nuevo, nil, 0o644); err != nil {
					t.Fatalf("crear historial nuevo vacío: %v", err)
				}
			}

			got, err := store.DefaultPath()
			if err != nil {
				t.Fatalf("DefaultPath: %v", err)
			}
			if got != nuevo {
				t.Fatalf("ruta = %q, quiero %q", got, nuevo)
			}
		})
	}
}

func TestDefaultPathPrefiereHistorialNuevo(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("XDG_DATA_HOME", dir)
	legacyDir := filepath.Join(dir, "api-noticias-y-cves")
	if err := os.MkdirAll(legacyDir, 0o755); err != nil {
		t.Fatalf("mkdir legacy: %v", err)
	}
	if err := os.WriteFile(filepath.Join(legacyDir, "scans.db"), []byte("viejo"), 0o644); err != nil {
		t.Fatalf("crear historial viejo: %v", err)
	}
	nuevoDir := filepath.Join(dir, "skad")
	if err := os.MkdirAll(nuevoDir, 0o755); err != nil {
		t.Fatalf("mkdir nuevo: %v", err)
	}
	nuevo := filepath.Join(nuevoDir, "scans.db")
	if err := os.WriteFile(nuevo, []byte("historial"), 0o644); err != nil {
		t.Fatalf("crear historial nuevo: %v", err)
	}

	got, err := store.DefaultPath()
	if err != nil {
		t.Fatalf("DefaultPath: %v", err)
	}
	if got != nuevo {
		t.Fatalf("ruta = %q, quiero %q", got, nuevo)
	}
}
