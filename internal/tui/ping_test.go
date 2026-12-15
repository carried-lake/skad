package tui

import (
	"strings"
	"testing"

	"github.com/fabian/skad/internal/exposure"
	"github.com/fabian/skad/internal/priority"
)

func TestPingArtAnchoFijo(t *testing.T) {
	for _, mood := range []pingMood{pingCalm, pingScanning, pingAlert, pingClean} {
		art := pingArt(mood)
		if len(art) != pingHeight {
			t.Fatalf("mood %d: %d líneas, esperaba %d", mood, len(art), pingHeight)
		}
		for i, segs := range art {
			var b strings.Builder
			for _, seg := range segs {
				b.WriteString(seg.text)
			}
			line := b.String()
			if got := len(line); got != pingWidth {
				t.Fatalf("mood %d, línea %d: ancho %d, esperaba %d: %q", mood, i, got, pingWidth, line)
			}
			for _, r := range line {
				if r < 0x20 || r > 0x7e {
					t.Fatalf("mood %d, línea %d: carácter no ASCII imprimible %q", mood, i, r)
				}
			}
		}
	}
}

func TestPingMood(t *testing.T) {
	cases := []struct {
		name  string
		setup func(*Model)
		want  pingMood
	}{
		{"cargando", func(m *Model) { m.loading = true }, pingScanning},
		{"limpio", func(m *Model) {}, pingClean},
		{"revisar", func(m *Model) { m.report.Revisar = []priority.Candidate{{Key: "a"}} }, pingCalm},
		{"actuar", func(m *Model) { m.report.Actuar = []priority.Candidate{{Key: "a"}} }, pingAlert},
		{"exposición", func(m *Model) { m.findings = []exposure.Finding{{ID: "telnet"}} }, pingAlert},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var m Model
			tc.setup(&m)
			if got := m.pingMood(); got != tc.want {
				t.Fatalf("mood %d, esperaba %d", got, tc.want)
			}
		})
	}
}

func TestPingRenderSinColor(t *testing.T) {
	for _, mood := range []pingMood{pingCalm, pingScanning, pingAlert, pingClean} {
		lines := strings.Split(renderASCII(renderPing(mood)), "\n")
		if len(lines) != pingHeight {
			t.Fatalf("mood %d: %d líneas, esperaba %d", mood, len(lines), pingHeight)
		}
		for i, line := range lines {
			if got := len(line); got != pingWidth {
				t.Fatalf("mood %d, línea %d: ancho %d, esperaba %d: %q", mood, i, got, pingWidth, line)
			}
		}
	}
}

func TestPingCaption(t *testing.T) {
	for _, mood := range []pingMood{pingCalm, pingScanning, pingAlert, pingClean} {
		if strings.TrimSpace(pingCaption(mood)) == "" {
			t.Fatalf("mood %d: frase vacía", mood)
		}
	}
	if !strings.Contains(pingCaption(pingScanning), "revisa") {
		t.Fatalf("la frase de escaneo no indica que revisa: %q", pingCaption(pingScanning))
	}
}

func TestPingSoloConEspacio(t *testing.T) {
	model := priorityTestModel()

	model.width, model.height = 100, 30
	if model.showPing() || model.headerHeight() != 5 {
		t.Fatalf("100x30 no debería mostrar a Ping")
	}

	model.width, model.height = pingMinWidth, pingMinHeight
	if !model.showPing() || model.headerHeight() != pingHeight+1 {
		t.Fatalf("%dx%d debería mostrar a Ping", pingMinWidth, pingMinHeight)
	}
	view := renderASCII(model.render())
	if !strings.Contains(view, "[ .----. ]") || !strings.Contains(view, "INVENTARIO LOCAL") {
		t.Fatalf("header sin Ping o sin título:\n%s", view)
	}
}

func TestPantallaCargaMuestraPing(t *testing.T) {
	model := testModel()
	model.services = nil
	model.loading = true
	model.width, model.height = 120, 50

	view := renderASCII(model.render())
	if !strings.Contains(view, "|  oo|") {
		t.Fatalf("la carga no muestra a Ping escaneando:\n%s", view)
	}
	if !strings.Contains(view, "revisando") {
		t.Fatalf("la carga no muestra la frase de revisión:\n%s", view)
	}
}
