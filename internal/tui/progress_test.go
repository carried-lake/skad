package tui

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/fabian/skad/internal/inventory"
	"github.com/fabian/skad/internal/progress"
)

func TestProgresoCaptions(t *testing.T) {
	casos := []struct {
		name  string
		event progress.Event
		want  string
	}{
		{"descubrimiento", progress.Event{Phase: progress.PhaseDiscovery, State: progress.StateConsulting}, "buscando en la máquina"},
		{"deteccion", progress.Event{Phase: progress.PhaseDetection, Source: progress.SourceOSV, State: progress.StateConsulting}, "consultando con los profesionales (OSV)"},
		{"respuesta", progress.Event{Phase: progress.PhaseDetection, Source: progress.SourceCIRCL, State: progress.StateOK}, "encontró la respuesta de CIRCL, va por el siguiente"},
		{"cache", progress.Event{Phase: progress.PhaseEnrichment, Source: progress.SourceEPSS, State: progress.StateCache}, "tenía guardada la respuesta de EPSS"},
		{"error", progress.Event{Phase: progress.PhaseMetadata, Source: progress.SourceEUVD, State: progress.StateError}, "no obtuvo respuesta de EUVD"},
		{"omitida", progress.Event{Phase: progress.PhaseNews, Source: progress.SourceCSIRT, State: progress.StateSkipped}, "omitió a CSIRT"},
		{"exposicion", progress.Event{Phase: progress.PhaseExposure, State: progress.StateConsulting}, "puertas y ventanas"},
		{"prioridad", progress.Event{Phase: progress.PhasePriority, State: progress.StateConsulting}, "lista de prioridades"},
	}
	for _, caso := range casos {
		t.Run(caso.name, func(t *testing.T) {
			var p loadProgress
			p = p.apply(caso.event)
			if got := p.caption(); !strings.Contains(got, caso.want) {
				t.Fatalf("caption = %q, quiero %q", got, caso.want)
			}
		})
	}
}

func TestProgresoResumenYFuentes(t *testing.T) {
	at := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
	var p loadProgress
	p = p.apply(progress.Event{
		Phase: progress.PhaseDetection, Source: progress.SourceOSV,
		State: progress.StateConsulting, Current: 2, Total: 4,
		Detail: "apache2", At: at,
	})
	p = p.apply(progress.Event{
		Phase: progress.PhaseDetection, Source: progress.SourceArch,
		State: progress.StateCache, At: at,
	})
	p = p.apply(progress.Event{
		Phase: progress.PhaseMetadata, Source: progress.SourceCIRCL,
		State: progress.StateOK, Current: 12, Total: 40, At: at,
	})
	p = p.apply(progress.Event{
		Phase: progress.PhaseMetadata, Source: progress.SourceEUVD,
		State: progress.StateError, Current: 12, Total: 40, At: at,
	})
	resumen := p.summaryLine(at.Add(12 * time.Second))
	if !strings.Contains(resumen, "Metadatos CVE") || !strings.Contains(resumen, "EUVD") ||
		!strings.Contains(resumen, "12/40") {
		t.Fatalf("resumen = %q", resumen)
	}
	lineas := strings.Join(p.sourceLines(), "\n")
	for _, want := range []string{"OSV", "consultando", "Arch", "caché", "CIRCL", "listo", "EUVD", "sin respuesta"} {
		if !strings.Contains(lineas, want) {
			t.Fatalf("faltan %q en fuentes:\n%s", want, lineas)
		}
	}
	if strings.Index(lineas, "OSV") > strings.Index(lineas, "Arch") ||
		strings.Index(lineas, "Arch") > strings.Index(lineas, "CIRCL") {
		t.Fatalf("orden de fuentes inesperado:\n%s", lineas)
	}
}

func TestProgresoEsperaProlongada(t *testing.T) {
	at := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
	var p loadProgress
	p = p.apply(progress.Event{
		Phase: progress.PhaseDetection, Source: progress.SourceEUVD,
		State: progress.StateConsulting, At: at,
	})
	resumen := p.summaryLine(at.Add(20 * time.Second))
	if !strings.Contains(resumen, "esperando 20s") {
		t.Fatalf("resumen sin espera: %q", resumen)
	}
}

func TestProgresoUpdateYVista(t *testing.T) {
	model := NewModel(context.Background(), Options{Hostname: "demo-host"})
	model.width, model.height = 120, 50

	next, _ := model.Update(progressMsg{event: progress.Event{
		Phase: progress.PhaseDiscovery, State: progress.StateConsulting,
	}})
	actual := next.(Model)
	vista := renderASCII(actual.render())
	if !strings.Contains(vista, "buscando en la máquina") {
		t.Fatalf("vista sin frase de descubrimiento:\n%s", vista)
	}

	next, _ = actual.Update(progressMsg{event: progress.Event{
		Phase: progress.PhaseMetadata, Source: progress.SourceCIRCL,
		State: progress.StateOK, Current: 12, Total: 40,
	}})
	actual = next.(Model)
	vista = renderASCII(actual.render())
	for _, want := range []string{"encontró la respuesta de CIRCL", "Metadatos CVE", "12/40", "CIRCL", "listo"} {
		if !strings.Contains(vista, want) {
			t.Fatalf("vista sin %q:\n%s", want, vista)
		}
	}
}

func TestProgresoRecargaCompacta(t *testing.T) {
	model := testModel()
	model.loading = true
	model.progress = loadProgress{}.apply(progress.Event{
		Phase: progress.PhaseDetection, Source: progress.SourceOSV,
		State: progress.StateConsulting, Current: 2, Total: 4,
	})
	vista := renderASCII(model.render())
	if !strings.Contains(vista, "Detección") || !strings.Contains(vista, "OSV") ||
		!strings.Contains(vista, "2/4") {
		t.Fatalf("cabecera sin progreso compacto:\n%s", vista)
	}
	if !strings.Contains(vista, "SERVICIOS") || !strings.Contains(vista, "1 Prioridad") {
		t.Fatalf("la recarga compacta reemplazó los paneles:\n%s", vista)
	}
}

func TestNuevoModeloConservaObservador(t *testing.T) {
	var eventos []progress.Event
	model := NewModel(context.Background(), Options{
		Hostname: "demo-host",
		Inventory: inventory.Options{OnProgress: func(event progress.Event) {
			eventos = append(eventos, event)
		}},
	})
	if model.opts.Inventory.OnProgress == nil {
		t.Fatal("NewModel perdió el observador de progreso")
	}
	model.opts.Inventory.OnProgress(progress.Event{Phase: progress.PhaseDiscovery})
	if len(eventos) != 1 {
		t.Fatalf("observador previo recibió %d eventos", len(eventos))
	}
}
