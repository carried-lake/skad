package enrich

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func demoPath(t *testing.T, name string) string {
	t.Helper()
	return filepath.Join("..", "..", "demo", name)
}

func TestParseKEVRellenaEntradas(t *testing.T) {
	payload := `{
	  "dateReleased": "2026-12-03T17:50:29.3601Z",
	  "vulnerabilities": [{
	    "cveID": "CVE-2024-38475",
	    "vendorProject": "Apache",
	    "product": "HTTP Server",
	    "vulnerabilityName": "Improper Escaping",
	    "dateAdded": "2025-05-01"
	  }]
	}`

	catalog, err := ParseKEV([]byte(payload))
	if err != nil {
		t.Fatalf("ParseKEV: %v", err)
	}
	if got := catalog.ReleasedAt.Format("2006-01-02"); got != "2026-12-03" {
		t.Fatalf("fecha de catálogo = %q", got)
	}
	entry, ok := catalog.Entries["CVE-2024-38475"]
	if !ok {
		t.Fatalf("falta la entrada: %+v", catalog.Entries)
	}
	if entry.VendorProject != "Apache" || entry.Product != "HTTP Server" {
		t.Fatalf("entrada = %+v", entry)
	}
	if entry.DateAdded.Format("2006-01-02") != "2025-05-01" {
		t.Fatalf("fecha de alta = %v", entry.DateAdded)
	}
}

func TestParseKEVRechazaFormato(t *testing.T) {
	cases := map[string]string{
		"json roto":            `{"vulnerabilities": [`,
		"sin vulnerabilidades": `{"dateReleased": "2026-12-03T17:50:29Z"}`,
		"lista vacía":          `{"dateReleased": "2026-12-03T17:50:29Z", "vulnerabilities": []}`,
		"sin cveID":            `{"vulnerabilities": [{"dateAdded": "2025-05-01"}]}`,
		"fecha inválida":       `{"vulnerabilities": [{"cveID": "CVE-2024-1", "dateAdded": "ayer"}]}`,
	}
	for name, payload := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := ParseKEV([]byte(payload)); err == nil {
				t.Fatal("esperaba error de formato")
			}
		})
	}
}

func TestParseKEVDemoFixture(t *testing.T) {
	raw, err := os.ReadFile(demoPath(t, "kev.json"))
	if err != nil {
		t.Fatalf("leer fixture: %v", err)
	}
	catalog, err := ParseKEV(raw)
	if err != nil {
		t.Fatalf("ParseKEV: %v", err)
	}
	if len(catalog.Entries) != 4 {
		t.Fatalf("entradas = %d, quiero 4", len(catalog.Entries))
	}
	entry, ok := catalog.Entries["CVE-2024-38475"]
	if !ok {
		t.Fatal("falta CVE-2024-38475")
	}
	if entry.DateAdded != time.Date(2025, 5, 1, 0, 0, 0, 0, time.UTC) {
		t.Fatalf("fecha de alta = %v", entry.DateAdded)
	}
	if _, ok := catalog.Entries["CVE-2026-0001"]; !ok {
		t.Fatal("falta la CVE Windows de la demo")
	}
}
