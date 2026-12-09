package tui

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/fabian/api-noticias-y-cves/internal/watchlist"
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
	for _, needle := range []string{"ENCUESTA DE INICIO", "Detectadas", "apache2", "Seguidas", "php"} {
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
	model, _ = updateKey(t, model, "d")
	model, _ = updateKey(t, model, "esc")

	if len(fake.items) != 1 || fake.items[0].Label != "apache2" {
		t.Fatalf("omitir modificó la base: %#v", fake.items)
	}
	if len(model.watchlistItems) != 1 || model.watchlistItems[0].Label != "apache2" {
		t.Fatalf("omitir modificó la watchlist oficial: %#v", model.watchlistItems)
	}
	if model.survey.open {
		t.Fatal("esc no cerró la encuesta")
	}
	if !model.surveyResult.open || model.surveyResult.sent {
		t.Fatalf("resultado = %+v, quiero omitido", model.surveyResult)
	}
	view := renderASCII(model.render())
	for _, needle := range []string{"Encuesta omitida", "Se ha omitido la encuesta", "default encontrados"} {
		if !strings.Contains(view, needle) {
			t.Fatalf("resultado sin %q:\n%s", needle, view)
		}
	}

	model, _ = updateKey(t, model, "enter")
	if model.surveyResult.open || model.view != viewPriority {
		t.Fatalf("enter no continuó a Prioridad: view=%v result=%+v", model.view, model.surveyResult)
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
