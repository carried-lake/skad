package watch

import (
	"testing"
	"time"

	"github.com/fabian/api-noticias-y-cves/internal/alert"
	"github.com/fabian/api-noticias-y-cves/internal/store"
)

func TestResumenUnaVezPorDia(t *testing.T) {
	first := time.Date(2026, 12, 6, 8, 0, 0, 0, time.Local)
	second := time.Date(2026, 12, 6, 18, 30, 0, 0, time.Local)
	if SummaryKey(first) != SummaryKey(second) {
		t.Fatalf("claves distintas el mismo día: %q y %q", SummaryKey(first), SummaryKey(second))
	}
	if SummaryKey(first) != "resumen:2026-12-06" {
		t.Fatalf("clave = %q", SummaryKey(first))
	}
}

func TestResumenDiaSiguiente(t *testing.T) {
	first := time.Date(2026, 12, 6, 8, 0, 0, 0, time.Local)
	next := time.Date(2026, 12, 7, 8, 0, 0, 0, time.Local)
	if SummaryKey(first) == SummaryKey(next) {
		t.Fatalf("misma clave para días distintos: %q", SummaryKey(first))
	}
}

func TestResumenSinHallazgos(t *testing.T) {
	event, ok := SummaryEvent(time.Date(2026, 12, 6, 8, 0, 0, 0, time.Local),
		8, "vm-scan-01", Plan{}, nil)
	if !ok {
		t.Fatal("el resumen debe generarse también sin hallazgos")
	}
	if event.Summary == nil || event.Summary.Total != 0 {
		t.Fatalf("resumen = %+v", event.Summary)
	}
	if event.Type != alert.TipoResumen || event.Host != "vm-scan-01" {
		t.Fatalf("evento = %+v", event)
	}
}

func TestResumenAntesDeLaHora(t *testing.T) {
	early := time.Date(2026, 12, 6, 7, 59, 0, 0, time.Local)
	if SummaryDue(early, 8) {
		t.Fatal("no debe estar listo antes de las 8")
	}
	onTime := time.Date(2026, 12, 6, 8, 0, 0, 0, time.Local)
	if !SummaryDue(onTime, 8) {
		t.Fatal("debe estar listo a las 8")
	}
	if _, ok := SummaryEvent(early, 8, "host", Plan{}, nil); ok {
		t.Fatal("SummaryEvent no debe generar un evento antes de la hora")
	}
}

func TestResumenCuentaSilenciados(t *testing.T) {
	plan := Plan{Actuar: 2, Revisar: 5, Silenciados: 3}
	event, ok := SummaryEvent(time.Date(2026, 12, 6, 9, 0, 0, 0, time.Local),
		8, "host", plan, []store.Source{{Name: "trivy", UpdatedAt: time.Now()}})
	if !ok {
		t.Fatal("esperaba resumen")
	}
	if event.Summary.Actuar != 2 || event.Summary.Revisar != 5 ||
		event.Summary.Silenciados != 3 || event.Summary.Total != 10 {
		t.Fatalf("resumen = %+v", event.Summary)
	}
	if len(event.Sources) != 1 || event.Sources[0].Name != "trivy" {
		t.Fatalf("sources = %+v", event.Sources)
	}
}
