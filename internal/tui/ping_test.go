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

func TestPingEscaneoAnima(t *testing.T) {
	distintos := map[string]bool{}
	for frame := 0; frame < pingFrameCount; frame++ {
		lineas := strings.Split(renderASCII(renderPingFrame(pingScanning, frame)), "\n")
		if len(lineas) != pingHeight {
			t.Fatalf("frame %d: %d líneas, esperaba %d", frame, len(lineas), pingHeight)
		}
		for i, linea := range lineas {
			if got := len(linea); got != pingWidth {
				t.Fatalf("frame %d, línea %d: ancho %d, esperaba %d: %q",
					frame, i, got, pingWidth, linea)
			}
		}
		distintos[renderASCII(renderPingFrame(pingScanning, frame))] = true
	}
	if len(distintos) < 2 {
		t.Fatal("la animación de escaneo no cambia entre frames")
	}
	if renderASCII(renderPingFrame(pingScanning, pingFrameCount)) !=
		renderASCII(renderPingFrame(pingScanning, 0)) {
		t.Fatal("la animación debe volver al primer frame")
	}
	if renderASCII(renderPingFrame(pingAlert, 1)) != renderASCII(renderPingFrame(pingAlert, 0)) {
		t.Fatal("el ánimo alerta no debe animarse")
	}
}

func TestCargaAvanzaAnimacionPing(t *testing.T) {
	model := testModel()
	model.services = nil
	model.loading = true
	model.width, model.height = 120, 50
	if model.pingFrame != 0 {
		t.Fatalf("frame inicial = %d, esperaba 0", model.pingFrame)
	}
	antes := renderASCII(model.render())

	next, cmd := model.Update(pingTickMsg{})
	actual := next.(Model)
	if cmd == nil {
		t.Fatal("el tick debe reprogramarse mientras carga")
	}
	if actual.pingFrame == model.pingFrame {
		t.Fatal("el tick no avanzó el frame de Ping")
	}
	if renderASCII(actual.render()) == antes {
		t.Fatal("la pantalla de carga no cambió con el frame")
	}

	actual.loading = false
	next, cmd = actual.Update(pingTickMsg{})
	if cmd != nil {
		t.Fatal("sin carga no debe reprogramarse el tick")
	}
	if next.(Model).pingFrame != actual.pingFrame {
		t.Fatal("sin carga no debe avanzar el frame")
	}
}
