package store

import (
	"path/filepath"
	"testing"
)

func TestDefaultPathWindows(t *testing.T) {
	local := `C:\Users\lab\AppData\Local`
	home := `C:\Users\lab`
	getenv := func(key string) string {
		if key == "LocalAppData" {
			return local
		}
		return ""
	}

	got := defaultPath("windows", getenv, home)
	want := filepath.Join(local, "api-noticias-y-cves", "scans.db")
	if filepath.ToSlash(got) != filepath.ToSlash(want) {
		t.Fatalf("ruta = %q, quiero %q", got, want)
	}

	fallback := defaultPath("windows", func(string) string { return "" }, home)
	wantFallback := filepath.Join(home, "AppData", "Local", "api-noticias-y-cves", "scans.db")
	if filepath.ToSlash(fallback) != filepath.ToSlash(wantFallback) {
		t.Fatalf("fallback = %q, quiero %q", fallback, wantFallback)
	}
}

func TestDefaultPathLinuxConservaXDG(t *testing.T) {
	getenv := func(key string) string {
		if key == "XDG_DATA_HOME" {
			return "/var/lib/lab"
		}
		return ""
	}
	got := defaultPath("linux", getenv, "/home/lab")
	want := filepath.Join("/var/lib/lab", "api-noticias-y-cves", "scans.db")
	if got != want {
		t.Fatalf("ruta = %q, quiero %q", got, want)
	}

	got = defaultPath("linux", func(string) string { return "" }, "/home/lab")
	want = filepath.Join("/home/lab", ".local", "share", "api-noticias-y-cves", "scans.db")
	if got != want {
		t.Fatalf("ruta sin XDG = %q, quiero %q", got, want)
	}
}
