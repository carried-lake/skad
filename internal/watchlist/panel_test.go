package watchlist

import (
	"errors"
	"testing"
	"time"
)

func TestPanelFilterNormaliza(t *testing.T) {
	casos := []struct {
		nombre   string
		filtro   PanelFilter
		severida string
		limite   int
	}{
		{"severidad y límite", PanelFilter{Severidad: " high ", Limite: 25}, "HIGH", 25},
		{"límite cero", PanelFilter{}, "", 100},
		{"límite excesivo", PanelFilter{Limite: 500}, "", 100},
	}
	for _, caso := range casos {
		t.Run(caso.nombre, func(t *testing.T) {
			obtenido := PrepararPanelFilter(caso.filtro)
			if obtenido.Severidad != caso.severida || obtenido.Limite != caso.limite {
				t.Fatalf("filtro = %+v", obtenido)
			}
		})
	}
}

func TestCursorPanelIdaYVuelta(t *testing.T) {
	fecha := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	casos := []PanelCursor{
		{Rank: 3, Fecha: &fecha, CVEID: "CVE-2026-0001"},
		{Rank: 1, FechaNula: true, CVEID: "CVE-2026-0002"},
		{Rank: 0, CVEID: "CVE-2026-0003"},
		{Rank: 3, Fecha: &fecha, CVEID: "CVE-2026-0004", Offset: 100,
			Anterior: &PanelCursor{Rank: 4, Fecha: &fecha, CVEID: "CVE-2026-0000", Offset: 0}},
	}
	for _, esperado := range casos {
		raw := CodificarCursorPanel(esperado)
		if raw == "" {
			t.Fatal("cursor codificado vacío")
		}
		obtenido, err := DecodificarCursorPanel(raw)
		if err != nil {
			t.Fatalf("Decodificar: %v", err)
		}
		if obtenido.Rank != esperado.Rank || obtenido.CVEID != esperado.CVEID ||
			obtenido.Offset != esperado.Offset {
			t.Fatalf("cursor = %+v, esperado %+v", obtenido, esperado)
		}
		if esperado.FechaNula && obtenido.Fecha != nil {
			t.Fatalf("fecha = %v, esperada nula", obtenido.Fecha)
		}
		if esperado.Fecha != nil && (obtenido.Fecha == nil || !obtenido.Fecha.Equal(*esperado.Fecha)) {
			t.Fatalf("fecha = %v, esperada %v", obtenido.Fecha, esperado.Fecha)
		}
		if esperado.Anterior != nil {
			if obtenido.Anterior == nil || obtenido.Anterior.CVEID != esperado.Anterior.CVEID {
				t.Fatalf("anterior = %+v, esperado %+v", obtenido.Anterior, esperado.Anterior)
			}
		}
	}
}

func TestCursorPanelVacioEInvalido(t *testing.T) {
	if cursor, err := DecodificarCursorPanel("  "); err != nil || cursor != nil {
		t.Fatalf("cursor vacío = %+v, err = %v", cursor, err)
	}
	for _, raw := range []string{"no-base64!", "eyJ4IjoxfQ"} {
		if _, err := DecodificarCursorPanel(raw); !errors.Is(err, ErrCursorPanel) {
			t.Fatalf("raw %q err = %v, esperado ErrCursorPanel", raw, err)
		}
	}
}
