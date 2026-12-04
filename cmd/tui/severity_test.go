package main

import (
	"strings"
	"testing"

	"github.com/fabian/api-noticias-y-cves/internal/priority"
)

func TestResolveMinSeverity(t *testing.T) {
	t.Setenv("TUI_MIN_SEVERITY", "")

	level, err := resolveMinSeverity("")
	if err != nil || level != priority.LevelAlta {
		t.Fatalf("default = %v, %v", level, err)
	}

	level, err = resolveMinSeverity("media")
	if err != nil || level != priority.LevelMedia {
		t.Fatalf("flag media = %v, %v", level, err)
	}
}

func TestResolveMinSeverityFlagGanaSobreEntorno(t *testing.T) {
	t.Setenv("TUI_MIN_SEVERITY", "baja")
	level, err := resolveMinSeverity("critica")
	if err != nil || level != priority.LevelCritica {
		t.Fatalf("flag sobre entorno = %v, %v", level, err)
	}
}

func TestResolveMinSeverityEntorno(t *testing.T) {
	t.Setenv("TUI_MIN_SEVERITY", "todas")
	level, err := resolveMinSeverity("")
	if err != nil || level != priority.LevelTodas {
		t.Fatalf("entorno = %v, %v", level, err)
	}
}

func TestResolveMinSeverityInvalido(t *testing.T) {
	t.Setenv("TUI_MIN_SEVERITY", "")
	if _, err := resolveMinSeverity("urgente"); err == nil {
		t.Fatal("esperaba error para el flag inválido")
	} else if !strings.Contains(err.Error(), "--min-severity") || !strings.Contains(err.Error(), "alta") {
		t.Fatalf("el error no nombra el flag y los valores: %v", err)
	}

	t.Setenv("TUI_MIN_SEVERITY", "urgente")
	if _, err := resolveMinSeverity(""); err == nil {
		t.Fatal("esperaba error para el entorno inválido")
	} else if !strings.Contains(err.Error(), "TUI_MIN_SEVERITY") || !strings.Contains(err.Error(), "alta") {
		t.Fatalf("el error no nombra la variable y los valores: %v", err)
	}
}
