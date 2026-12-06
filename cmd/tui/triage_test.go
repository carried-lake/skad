package main

import (
	"bytes"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fabian/api-noticias-y-cves/internal/store"
	"github.com/fabian/api-noticias-y-cves/internal/triage"
)

func triageTestDB(t *testing.T) string {
	t.Helper()
	return filepath.Join(t.TempDir(), "scans.db")
}

func TestTriageListaVaciaJSON(t *testing.T) {
	var out, errOut bytes.Buffer
	code := triageCommand([]string{"--db", triageTestDB(t), "--json"}, &out, &errOut)
	if code != 0 {
		t.Fatalf("código = %d, stderr = %s", code, errOut.String())
	}
	var entries []store.TriageEntry
	if err := json.Unmarshal(out.Bytes(), &entries); err != nil {
		t.Fatalf("JSON inválido: %v (%s)", err, out.String())
	}
	if len(entries) != 0 {
		t.Fatalf("entradas = %+v", entries)
	}
}

func TestTriageSetYLista(t *testing.T) {
	db := triageTestDB(t)
	var out, errOut bytes.Buffer
	code := triageCommand([]string{
		"--db", db, "--set", "cve:apache2:CVE-2026-0001",
		"--state", "en revisión", "--note", "mirando parche", "--json",
	}, &out, &errOut)
	if code != 0 {
		t.Fatalf("set código = %d, stderr = %s", code, errOut.String())
	}

	out.Reset()
	code = triageCommand([]string{"--db", db, "--json"}, &out, &errOut)
	if code != 0 {
		t.Fatalf("lista código = %d, stderr = %s", code, errOut.String())
	}
	var entries []store.TriageEntry
	if err := json.Unmarshal(out.Bytes(), &entries); err != nil {
		t.Fatalf("JSON inválido: %v (%s)", err, out.String())
	}
	if len(entries) != 1 {
		t.Fatalf("entradas = %+v", entries)
	}
	if entries[0].State != triage.EnRevision || entries[0].Note != "mirando parche" {
		t.Fatalf("entrada = %+v", entries[0])
	}
}

func TestTriageEstadoInvalido(t *testing.T) {
	db := triageTestDB(t)
	var out, errOut bytes.Buffer
	code := triageCommand([]string{
		"--db", db, "--set", "cve:apache2:CVE-2026-0001", "--state", "ignorado",
	}, &out, &errOut)
	if code != 2 {
		t.Fatalf("código = %d, quiero 2", code)
	}
	if !strings.Contains(errOut.String(), "nuevo") {
		t.Fatalf("stderr = %q, quiero los estados válidos", errOut.String())
	}

	out.Reset()
	if code := triageCommand([]string{"--db", db, "--json"}, &out, &errOut); code != 0 {
		t.Fatalf("lista código = %d", code)
	}
	if strings.TrimSpace(out.String()) != "[]" {
		t.Fatalf("la base quedó con datos: %s", out.String())
	}
}

func TestTriageListaTexto(t *testing.T) {
	db := triageTestDB(t)
	var out, errOut bytes.Buffer
	if code := triageCommand([]string{
		"--db", db, "--set", "telnet-23", "--state", "riesgo_aceptado",
	}, &out, &errOut); code != 0 {
		t.Fatalf("set código = %d, stderr = %s", code, errOut.String())
	}

	out.Reset()
	if code := triageCommand([]string{"--db", db}, &out, &errOut); code != 0 {
		t.Fatalf("lista código = %d, stderr = %s", code, errOut.String())
	}
	if !strings.Contains(out.String(), "RIESGO ACEPTADO") {
		t.Fatalf("salida = %q", out.String())
	}
}
