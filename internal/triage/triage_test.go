package triage

import (
	"errors"
	"testing"
)

func TestParseEstados(t *testing.T) {
	cases := map[string]State{
		"nuevo":           Nuevo,
		" NUEVO ":         Nuevo,
		"en_revision":     EnRevision,
		"en revisión":     EnRevision,
		"EN_REVISION":     EnRevision,
		"mitigado":        Mitigado,
		"riesgo_aceptado": RiesgoAceptado,
		"riesgo aceptado": RiesgoAceptado,
		"RIESGO_ACEPTADO": RiesgoAceptado,
	}
	for input, want := range cases {
		got, err := Parse(input)
		if err != nil {
			t.Fatalf("Parse(%q) error = %v", input, err)
		}
		if got != want {
			t.Fatalf("Parse(%q) = %q, quiero %q", input, got, want)
		}
	}
}

func TestParseEstadoInvalido(t *testing.T) {
	if _, err := Parse("ignorado"); !errors.Is(err, ErrEstadoInvalido) {
		t.Fatalf("error = %v, quiero ErrEstadoInvalido", err)
	}
	if _, err := Parse(""); !errors.Is(err, ErrEstadoInvalido) {
		t.Fatalf("error vacío = %v, quiero ErrEstadoInvalido", err)
	}
}

func TestEntryNormalize(t *testing.T) {
	entry, err := Entry{Key: "  cve:apache2:CVE-2026-0001 ", State: "EN REVISIÓN", Note: "  mirando "}.Normalize()
	if err != nil {
		t.Fatalf("Normalize error = %v", err)
	}
	if entry.Key != "cve:apache2:CVE-2026-0001" {
		t.Fatalf("key = %q", entry.Key)
	}
	if entry.State != EnRevision {
		t.Fatalf("estado = %q", entry.State)
	}
	if entry.Note != "mirando" {
		t.Fatalf("nota = %q", entry.Note)
	}
	if _, err := (Entry{Key: " "}).Normalize(); !errors.Is(err, ErrClaveVacia) {
		t.Fatalf("key vacía: error = %v", err)
	}
}
