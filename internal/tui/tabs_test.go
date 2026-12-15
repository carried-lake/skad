package tui

import (
	"strconv"
	"strings"
	"testing"
)

func TestTabsTeclasBarraYAlias(t *testing.T) {
	model := priorityTestModel()
	views := []viewMode{viewPriority, viewInventory, viewChanges, viewTechnologies, viewAgents}
	for i, want := range views {
		model, _ = updateKey(t, model, strconv.Itoa(i+1))
		if model.view != want {
			t.Fatalf("tecla %d abrió vista %v, quiero %v", i+1, model.view, want)
		}
	}

	model.view = viewPriority
	bar := renderASCII(model.renderTabBar())
	for _, needle := range []string{"[1 Prioridad]", "2 Inventario", "3 Cambios", "4 Tecnologías", "5 Agente (en trabajo)"} {
		if !strings.Contains(bar, needle) {
			t.Fatalf("barra sin %q:\n%s", needle, bar)
		}
	}

	model, _ = updateKey(t, model, "4")
	bar = renderASCII(model.renderTabBar())
	if !strings.Contains(bar, "[4 Tecnologías]") {
		t.Fatalf("la pestaña activa no se resalta:\n%s", bar)
	}

	model, _ = updateKey(t, model, "v")
	if model.view != viewInventory {
		t.Fatal("v no llevó a Inventario")
	}
	model, _ = updateKey(t, model, "n")
	if model.view != viewChanges {
		t.Fatal("n no llevó a Cambios")
	}
}

func TestAgentPlaceholder(t *testing.T) {
	model := priorityTestModel()
	model, _ = updateKey(t, model, "5")
	if model.view != viewAgents {
		t.Fatal("5 no abrió la pestaña Agente")
	}

	body := renderASCII(model.renderAgentBody())
	for _, needle := range []string{"AGENTE", "en trabajo", "aún no está disponible"} {
		if !strings.Contains(body, needle) {
			t.Fatalf("cuerpo del Agente sin %q:\n%s", needle, body)
		}
	}
	for _, forbidden := range []string{"Actuar ahora", "formulario", "resultado"} {
		if strings.Contains(body, forbidden) {
			t.Fatalf("el Agente no debe ofrecer %q:\n%s", forbidden, body)
		}
	}

	model, _ = updateKey(t, model, "esc")
	if model.view != viewPriority {
		t.Fatal("esc no volvió a Prioridad desde Agente")
	}
	model, _ = updateKey(t, model, "5")
	model, _ = updateKey(t, model, "1")
	if model.view != viewPriority {
		t.Fatal("1 no volvió a Prioridad desde Agente")
	}
}

func TestTabsFooterYAltura(t *testing.T) {
	model := priorityTestModel()
	if got := model.headerHeight(); got != 5 {
		t.Fatalf("headerHeight = %d, quiero 5", got)
	}
	footer := renderASCII(strings.Join(model.footerLines(), "\n"))
	if !strings.Contains(footer, "[1-5] pestañas") {
		t.Fatalf("footer sin las pestañas:\n%s", footer)
	}
	if !strings.Contains(footer, "[pgup/pgdn] página") {
		t.Fatalf("footer sin el paginado:\n%s", footer)
	}

	model.view = viewTechnologies
	footer = renderASCII(strings.Join(model.footerLines(), "\n"))
	if !strings.Contains(footer, "[e] encuesta") {
		t.Fatalf("footer de Tecnologías sin la encuesta:\n%s", footer)
	}

	view := renderASCII(model.render())
	lines := strings.Split(strings.TrimRight(view, "\n"), "\n")
	if len(lines) != 30 {
		t.Fatalf("alto = %d líneas, quiero 30", len(lines))
	}
}

func TestPaginaInventario(t *testing.T) {
	model := testModel()
	model.view = viewInventory
	model.cursor = 0
	model, _ = updateKey(t, model, "pgdown")
	if model.cursor != len(model.visibleServices())-1 {
		t.Fatalf("pgdown dejó cursor=%d, quiero el final de la lista", model.cursor)
	}
	model, _ = updateKey(t, model, "pgup")
	if model.cursor != 0 {
		t.Fatalf("pgup dejó cursor=%d, quiero 0", model.cursor)
	}
}
