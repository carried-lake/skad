package tui

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/fabian/skad/internal/watchlist"
)

func surveyModel(fake *fakeWatchlist) Model {
	model := NewModel(context.Background(), Options{Hostname: "demo-host", Watchlist: fake})
	model.width, model.height = 100, 30
	model = model.withInventory(testBundle())
	model.watchlistItems = append([]watchlist.LocalItem{}, fake.items...)
	return model.maybeOpenSurvey()
}

func addSurveyDraft(t *testing.T, model Model, label, aliases string) Model {
	t.Helper()
	model, _ = updateKey(t, model, "i")
	for _, r := range label {
		model, _ = updateKey(t, model, string(r))
	}
	model, _ = updateKey(t, model, "tab")
	for _, r := range aliases {
		model, _ = updateKey(t, model, string(r))
	}
	model, _ = updateKey(t, model, "enter")
	return model
}

func sendSurvey(t *testing.T, model Model) Model {
	t.Helper()
	model, cmd := updateKey(t, model, "alt+e")
	if cmd == nil {
		t.Fatal("alt+e no devolvió el envío")
	}
	msg, ok := cmd().(surveyResultMsg)
	if !ok {
		t.Fatalf("alt+e devolvió %T, quiero surveyResultMsg", cmd())
	}
	next, _ := model.Update(msg)
	return next.(Model)
}

func TestSurveyOpenMuestraDetectadasYSeguidas(t *testing.T) {
	fake := &fakeWatchlist{items: []watchlist.LocalItem{{ID: 1, Label: "php", Aliases: []string{"php8"}}}}
	model := surveyModel(fake)

	if !model.survey.open {
		t.Fatal("la encuesta no se abrió tras la primera carga")
	}
	view := renderASCII(model.render())
	for _, needle := range []string{"WATCHLIST", "Detectadas", "apache2", "Seguidas", "php"} {
		if !strings.Contains(view, needle) {
			t.Fatalf("encuesta sin %q:\n%s", needle, view)
		}
	}

	model, _ = updateKey(t, model, "esc")
	if model.survey.open {
		t.Fatal("esc no cerró la encuesta")
	}
	next, _ := model.Update(inventoryMsg{bundle: testBundle()})
	got := next.(Model)
	if got.survey.open {
		t.Fatal("la encuesta se reabrió al refrescar tras omitirla")
	}
}

func TestSurveyBorradorNoPersisteHastaEnviar(t *testing.T) {
	fake := &fakeWatchlist{}
	model := surveyModel(fake)

	model = addSurveyDraft(t, model, "  PHP  ", "php8, php8")
	if len(fake.items) != 0 {
		t.Fatalf("el borrador ya escribió en la base: %#v", fake.items)
	}
	if len(model.watchlistItems) != 0 {
		t.Fatalf("la watchlist oficial cambió antes de enviar: %#v", model.watchlistItems)
	}
	if len(model.survey.items) != 1 || model.survey.items[0].Label != "php" {
		t.Fatalf("borrador = %#v", model.survey.items)
	}

	model = sendSurvey(t, model)
	if len(fake.items) != 1 || fake.items[0].Label != "php" {
		t.Fatalf("fake tras enviar = %#v", fake.items)
	}
	if len(model.watchlistItems) != 1 {
		t.Fatalf("watchlist tras enviar = %#v", model.watchlistItems)
	}
	if model.survey.open {
		t.Fatal("enviar no cerró la encuesta")
	}
	if !model.surveyResult.open || !model.surveyResult.sent {
		t.Fatalf("resultado = %+v, quiero enviado", model.surveyResult)
	}
	view := renderASCII(model.render())
	for _, needle := range []string{"Datos enviados", "han actualizado la base de datos"} {
		if !strings.Contains(view, needle) {
			t.Fatalf("resultado sin %q:\n%s", needle, view)
		}
	}
}

func TestSurveyOmitirDescartaBorradorYResultado(t *testing.T) {
	fake := &fakeWatchlist{items: []watchlist.LocalItem{{ID: 1, Label: "apache2"}}}
	model := surveyModel(fake)

	model = addSurveyDraft(t, model, "php", "")
	model.survey.focus = surveyFocusFollowed
	model.survey.followedCursor = 0
	model, _ = updateKey(t, model, "d")
	model, _ = updateKey(t, model, "esc")
	if !model.survey.confirmDiscard {
		t.Fatal("esc con borrador no abrió la confirmación")
	}
	model, _ = updateKey(t, model, "enter")

	if len(fake.items) != 1 || fake.items[0].Label != "apache2" {
		t.Fatalf("omitir modificó la base: %#v", fake.items)
	}
	if len(model.watchlistItems) != 1 || model.watchlistItems[0].Label != "apache2" {
		t.Fatalf("omitir modificó la watchlist oficial: %#v", model.watchlistItems)
	}
	if model.survey.open {
		t.Fatal("esc + enter no cerró la encuesta")
	}
	if !model.surveyResult.open || model.surveyResult.sent || !model.surveyResult.discarded {
		t.Fatalf("resultado = %+v, quiero descartado", model.surveyResult)
	}
	view := renderASCII(model.render())
	for _, needle := range []string{"Sin cambios en la watchlist", "Se descartaron los cambios"} {
		if !strings.Contains(view, needle) {
			t.Fatalf("resultado sin %q:\n%s", needle, view)
		}
	}
	if strings.Contains(view, "default encontrados") {
		t.Fatalf("resultado no debe mencionar valores por defecto:\n%s", view)
	}

	model, _ = updateKey(t, model, "enter")
	if model.surveyResult.open || model.view != viewPriority {
		t.Fatalf("enter no continuó a Prioridad: view=%v result=%+v", model.view, model.surveyResult)
	}
}

func TestEncuestaDescarteConConfirmacion(t *testing.T) {
	fake := &fakeWatchlist{items: []watchlist.LocalItem{{ID: 1, Label: "apache2"}}}
	model := surveyModel(fake)
	model = addSurveyDraft(t, model, "php", "php8")
	model.survey.focus = surveyFocusFollowed
	model.survey.followedCursor = 0
	model, _ = updateKey(t, model, "d")
	if len(model.survey.pendingAdds) != 1 || len(model.survey.pendingDeletes) != 1 {
		t.Fatalf("borrador sin altas y bajas pendientes: +%d -%d",
			len(model.survey.pendingAdds), len(model.survey.pendingDeletes))
	}
	draftItems := append([]watchlist.LocalItem{}, model.survey.items...)
	draftFocus := model.survey.focus

	model, _ = updateKey(t, model, "esc")
	if !model.survey.open || !model.survey.confirmDiscard {
		t.Fatalf("esc con cambios no abrió confirmación: open=%v confirm=%v",
			model.survey.open, model.survey.confirmDiscard)
	}
	if len(fake.items) != 1 || fake.items[0].Label != "apache2" {
		t.Fatalf("la confirmación no debe escribir: %#v", fake.items)
	}
	confirmView := renderASCII(model.render())
	for _, needle := range []string{"descartar", "volver"} {
		if !strings.Contains(confirmView, needle) {
			t.Fatalf("confirmación sin %q:\n%s", needle, confirmView)
		}
	}

	model, _ = updateKey(t, model, "esc")
	if model.survey.confirmDiscard || !model.survey.open {
		t.Fatalf("volver cerró la encuesta o dejó la confirmación: open=%v confirm=%v",
			model.survey.open, model.survey.confirmDiscard)
	}
	if model.survey.focus != draftFocus || len(model.survey.items) != len(draftItems) ||
		len(model.survey.pendingAdds) != 1 || len(model.survey.pendingDeletes) != 1 {
		t.Fatalf("volver no conservó el borrador: focus=%v items=%+v +%d -%d",
			model.survey.focus, model.survey.items,
			len(model.survey.pendingAdds), len(model.survey.pendingDeletes))
	}

	model, _ = updateKey(t, model, "q")
	if !model.survey.confirmDiscard || !model.survey.open {
		t.Fatal("q con cambios no abrió confirmación")
	}
	model, cmd := updateKey(t, model, "enter")
	if cmd != nil {
		t.Fatal("confirmar el descarte no debe lanzar comandos de escritura")
	}
	if model.survey.open || !model.surveyResult.open {
		t.Fatalf("confirmar no cerró la encuesta: survey=%v result=%+v", model.survey.open, model.surveyResult)
	}
	if len(fake.items) != 1 || fake.items[0].Label != "apache2" {
		t.Fatalf("confirmar descartó cambios en la base: %#v", fake.items)
	}
	resultView := renderASCII(model.render())
	if !strings.Contains(resultView, "Sin cambios en la watchlist") {
		t.Fatalf("resultado sin el mensaje nuevo:\n%s", resultView)
	}
	if strings.Contains(resultView, "default encontrados") {
		t.Fatalf("resultado no debe atribuir valores por defecto:\n%s", resultView)
	}

	direct := surveyModel(&fakeWatchlist{})
	direct, _ = updateKey(t, direct, "esc")
	if direct.survey.open || direct.survey.confirmDiscard || !direct.surveyResult.open {
		t.Fatalf("sin cambios debe descartar directo: survey=%v confirm=%v result=%+v",
			direct.survey.open, direct.survey.confirmDiscard, direct.surveyResult)
	}
	directView := renderASCII(direct.render())
	if !strings.Contains(directView, "Sin cambios en la watchlist") {
		t.Fatalf("descarte directo sin mensaje nuevo:\n%s", directView)
	}
	if strings.Contains(directView, "default encontrados") {
		t.Fatalf("descarte directo menciona valores por defecto:\n%s", directView)
	}
}

func TestSurveyEditValidacionVisible(t *testing.T) {
	model := surveyModel(&fakeWatchlist{})
	model.survey.focus = surveyFocusLabel
	model.survey.label = "   "
	model, _ = updateKey(t, model, "enter")
	if model.survey.err == nil {
		t.Fatal("la etiqueta vacía no mostró error")
	}
	view := renderASCII(model.render())
	if !strings.Contains(strings.ToLower(view), "etiqueta") {
		t.Fatalf("la validación no es visible:\n%s", view)
	}
}

func TestSurveyRechazaAliasEnConflictoEnBorrador(t *testing.T) {
	fake := &fakeWatchlist{items: []watchlist.LocalItem{{
		ID: 1, Label: "apache http server", Aliases: []string{"apache2"},
	}}}
	model := surveyModel(fake)

	model = addSurveyDraft(t, model, "php", "apache2")
	if !errors.Is(model.survey.err, watchlist.ErrValidacion) {
		t.Fatalf("error = %v, esperado ErrValidacion", model.survey.err)
	}
	if !strings.Contains(model.survey.err.Error(), "apache2") {
		t.Fatalf("error = %q, esperado que nombre el alias", model.survey.err)
	}
	if len(model.survey.items) != 1 || len(model.survey.pendingAdds) != 0 {
		t.Fatalf("el borrador incorporó el ítem en conflicto: items=%+v adds=%+v",
			model.survey.items, model.survey.pendingAdds)
	}
	if len(fake.items) != 1 {
		t.Fatalf("se escribió en SQLite: %+v", fake.items)
	}
}

func TestSurveyRechazaEtiquetaEnConflictoConAliasActivo(t *testing.T) {
	fake := &fakeWatchlist{items: []watchlist.LocalItem{{
		ID: 1, Label: "apache http server", Aliases: []string{"apache2"},
	}}}
	model := surveyModel(fake)

	model = addSurveyDraft(t, model, "apache2", "")
	if !errors.Is(model.survey.err, watchlist.ErrValidacion) {
		t.Fatalf("error = %v, esperado ErrValidacion", model.survey.err)
	}
	if len(model.survey.items) != 1 || len(model.survey.pendingAdds) != 0 {
		t.Fatalf("el borrador incorporó la etiqueta en conflicto: items=%+v adds=%+v",
			model.survey.items, model.survey.pendingAdds)
	}
	if len(fake.items) != 1 {
		t.Fatalf("se escribió en SQLite: %+v", fake.items)
	}
}

func TestSurveyErrorDeBasePermiteOmitir(t *testing.T) {
	fake := &fakeWatchlist{listErr: errors.New("base local caída")}
	model := surveyModel(fake)

	next, _ := model.Update(watchlistListMsg{err: fake.listErr})
	model = next.(Model)
	view := renderASCII(model.render())
	if !strings.Contains(view, "base local caída") {
		t.Fatalf("la encuesta no muestra el error:\n%s", view)
	}
	model, _ = updateKey(t, model, "esc")
	if model.survey.open {
		t.Fatal("esc no permitió omitir la encuesta con error")
	}
}

func TestSurveyReopenDesdeTecnologias(t *testing.T) {
	fake := &fakeWatchlist{}
	model := surveyModel(fake)
	model, _ = updateKey(t, model, "esc")
	model, _ = updateKey(t, model, "enter")
	model.view = viewTechnologies

	model, _ = updateKey(t, model, "e")
	if !model.survey.open {
		t.Fatal("e no reabrió la encuesta desde Tecnologías")
	}
	help := renderASCII(model.renderHelp())
	if !strings.Contains(help, "encuesta") {
		t.Fatalf("la ayuda no documenta la encuesta:\n%s", help)
	}
}

func TestSurveyMuestraTeclasDeGuardarYDescartarEn80x24(t *testing.T) {
	model := surveyModel(&fakeWatchlist{})
	model.width, model.height = 80, 24
	view := renderASCII(model.render())
	for _, needle := range []string{"guardar", "descartar", "[alt+e / g]", "[esc / q]"} {
		if !strings.Contains(view, needle) {
			t.Fatalf("WATCHLIST 80x24 sin %q:\n%s", needle, view)
		}
	}
	lines := strings.Split(strings.TrimRight(view, "\n"), "\n")
	if len(lines) > 24 {
		t.Fatalf("WATCHLIST 80x24 ocupa %d líneas:\n%s", len(lines), view)
	}
	for _, line := range lines {
		if len([]rune(line)) > 80 {
			t.Fatalf("WATCHLIST 80x24 excede ancho: %q", line)
		}
	}
}

func TestSurveyCerrarDesdeTecnologiasVuelveATecnologias(t *testing.T) {
	model := surveyModel(&fakeWatchlist{})
	model, _ = updateKey(t, model, "esc")
	model, _ = updateKey(t, model, "enter")
	model, _ = updateKey(t, model, "4")
	model.focus = focusDetail
	model, _ = updateKey(t, model, "e")
	if !model.survey.open {
		t.Fatal("e no reabrió la encuesta")
	}
	model, _ = updateKey(t, model, "esc")
	model, _ = updateKey(t, model, "enter")
	if model.view != viewTechnologies {
		t.Fatalf("cerrar WATCHLIST volvió a %v, quiero Tecnologías", model.view)
	}
	if model.focus != focusDetail {
		t.Fatalf("cerrar WATCHLIST cambió el foco a %v, quiero Detalle", model.focus)
	}
}

func TestSurveyPaginadoDeListas(t *testing.T) {
	fake := &fakeWatchlist{}
	for i := 0; i < 7; i++ {
		fake.items = append(fake.items, watchlist.LocalItem{
			ID: int64(i + 1), Label: "tecnologia" + string(rune('a'+i)),
		})
	}
	model := surveyModel(fake)
	model.survey.focus = surveyFocusFollowed

	view := renderASCII(model.render())
	if !strings.Contains(view, "1–5 de 7") {
		t.Fatalf("la encuesta no indica el paginado:\n%s", view)
	}

	for i := 0; i < 6; i++ {
		model, _ = updateKey(t, model, "down")
	}
	view = renderASCII(model.render())
	if !strings.Contains(view, "tecnologiag") {
		t.Fatalf("↓ no llegó al último ítem:\n%s", view)
	}
	if !strings.Contains(view, "3–7 de 7") {
		t.Fatalf("la ventana no se desplazó:\n%s", view)
	}
}

func TestSurveyIndicaComandosDeEnviarYOmitir(t *testing.T) {
	model := surveyModel(&fakeWatchlist{})
	view := renderASCII(model.render())
	for _, needle := range []string{"alt+e", "esc", "q"} {
		if !strings.Contains(view, needle) {
			t.Fatalf("la encuesta no lista %q:\n%s", needle, view)
		}
	}
	for _, forbidden := range []string{"alt+s", "1-5"} {
		if strings.Contains(view, forbidden) {
			t.Fatalf("la encuesta no debe ofrecer %q:\n%s", forbidden, view)
		}
	}
}

func TestEtiquetasDeBotonesBreves(t *testing.T) {
	model := priorityTestModel()
	var rendered strings.Builder
	for _, view := range []viewMode{viewPriority, viewInventory, viewChanges, viewTechnologies, viewAgents} {
		model.view = view
		rendered.WriteString(renderASCII(strings.Join(model.footerLines(), "\n")))
		rendered.WriteString("\n")
		for _, item := range footerItems(view) {
			if words := len(strings.Fields(item.label)); words > 2 {
				t.Fatalf("etiqueta %q (%v) supera dos palabras", item.label, view)
			}
		}
	}

	survey := surveyModel(&fakeWatchlist{})
	rendered.WriteString(renderASCII(survey.renderSurvey()))
	rendered.WriteString("\n")
	result := surveyModel(&fakeWatchlist{})
	result = addSurveyDraft(t, result, "php", "")
	result = sendSurvey(t, result)
	rendered.WriteString(renderASCII(result.renderSurveyResult()))
	rendered.WriteString("\n")
	model.help = true
	rendered.WriteString(renderASCII(model.renderHelp()))

	text := rendered.String()
	for _, needle := range []string{"abrir", "ver todas", "guardar", "descartar", "continuar", "volver"} {
		if !strings.Contains(text, needle) {
			t.Fatalf("falta la etiqueta %q en botones:\n%s", needle, text)
		}
	}
	for _, forbidden := range []string{"[enter] CVE", "[a] todas", "omitir", "continuar a Prioridad"} {
		if strings.Contains(text, forbidden) {
			t.Fatalf("etiqueta vieja %q presente:\n%s", forbidden, text)
		}
	}
}

func TestSurveyOmiteConQ(t *testing.T) {
	model := surveyModel(&fakeWatchlist{})
	model.survey.focus = surveyFocusDetected
	model, _ = updateKey(t, model, "q")
	if model.survey.open || !model.surveyResult.open || model.surveyResult.sent {
		t.Fatalf("q no omitió la encuesta: survey=%v result=%+v", model.survey.open, model.surveyResult)
	}
}

func TestSurveyNumeroNoCambiaDePestana(t *testing.T) {
	model := surveyModel(&fakeWatchlist{})
	model, _ = updateKey(t, model, "4")
	if !model.survey.open || model.surveyResult.open {
		t.Fatal("4 no debe omitir la encuesta")
	}
	if model.view != viewPriority {
		t.Fatalf("4 cambió la vista a %v dentro de la encuesta", model.view)
	}

	model.survey.focus = surveyFocusLabel
	model, _ = updateKey(t, model, "2")
	if !model.survey.open {
		t.Fatal("2 no debe omitir la encuesta mientras se escribe")
	}
	if model.survey.label != "2" {
		t.Fatalf("label = %q, quiero \"2\"", model.survey.label)
	}
}

func TestSurveyEnviaConG(t *testing.T) {
	fake := &fakeWatchlist{}
	model := surveyModel(fake)
	model = addSurveyDraft(t, model, "php", "php8")

	model, cmd := updateKey(t, model, "g")
	if cmd == nil {
		t.Fatal("g no devolvió el envío")
	}
	msg, ok := cmd().(surveyResultMsg)
	if !ok {
		t.Fatalf("g devolvió %T", cmd())
	}
	next, _ := model.Update(msg)
	model = next.(Model)
	if len(fake.items) != 1 || fake.items[0].Label != "php" {
		t.Fatalf("g no envió el borrador: %#v", fake.items)
	}
	if !model.surveyResult.open || !model.surveyResult.sent {
		t.Fatalf("resultado = %+v", model.surveyResult)
	}
}
