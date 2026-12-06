package tui

import (
	"strings"
	"testing"
	"time"

	"github.com/fabian/api-noticias-y-cves/internal/store"
	"github.com/fabian/api-noticias-y-cves/internal/triage"
)

func TestDetalleMuestraTriageConNota(t *testing.T) {
	model := priorityTestModel()
	key := model.visibleCandidates()[0].Key
	model.triage = map[string]store.TriageEntry{
		key: {
			Key:       key,
			State:     triage.RiesgoAceptado,
			Note:      "aceptado",
			UpdatedAt: time.Now(),
		},
	}

	view := renderASCII(model.render())
	if !contains(view, "Triage") || !contains(view, "RIESGO ACEPTADO") {
		t.Fatalf("detalle sin triage:\n%s", view)
	}
	if !contains(view, "aceptado") {
		t.Fatalf("detalle sin la nota:\n%s", view)
	}
}

func TestDetalleSinTriageMuestraNuevo(t *testing.T) {
	model := priorityTestModel()
	model.triage = nil

	view := renderASCII(model.render())
	if !contains(view, "Triage") || !contains(view, strings.ToUpper("nuevo")) {
		t.Fatalf("detalle sin estado por defecto:\n%s", view)
	}
}
