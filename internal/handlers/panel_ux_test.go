package handlers

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/fabian/skad/internal/watchlist"
)

func TestPanelCoberturaParcialJuntoAlTituloYCeros(t *testing.T) {
	store := &fakePanelStore{
		items: []watchlist.Item{
			itemDemo(),
			{ID: "uuid-2", Label: "postgresql", Vendor: "postgresql", Product: "postgresql", Mode: watchlist.ModoExact},
		},
		counts:  map[string]int{"uuid-1": 347, "uuid-2": 0},
		matches: watchlist.MatchResult{Items: []watchlist.CVEMatch{matchDemo()}, Total: 347, Criticas: 1},
		cobertura: &watchlist.Cobertura{
			Total: 6829, SinCPE: 6421, SinProducto: 85,
		},
		run: &watchlist.SyncRun{
			StartedAt: time.Now().Add(-time.Hour), FinishedAt: ptrTime(time.Now().Add(-50 * time.Minute)),
			Status: "ok", Items: 4458,
		},
	}
	rec := httptest.NewRecorder()
	nuevoPanelTest(store, &fakePanelSyncer{}).Home(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	cuerpo := rec.Body.String()
	for _, texto := range []string{
		"347 CVEs podrían afectar tu stack",
		"347 coincidencias con tus etiquetas · 6829 en total.",
		"Última sync hace 1 h (4458)",
		"Cruce parcial:",
		"85 de 6829 CVEs no tienen datos de producto y no pueden coincidir.",
		`<span class="watchlist-count">0 CVEs</span>`,
		`<span class="watchlist-mode">coincidencia exacta · cruce parcial</span>`,
		"CVEs que podrían afectar tu stack",
	} {
		if !strings.Contains(cuerpo, texto) {
			t.Fatalf("falta %q en el panel:\n%s", texto, cuerpo)
		}
	}
	if strings.Contains(cuerpo, "CVEs detectados · cruce parcial") {
		t.Fatalf("el título no debe repetir la cifra del aviso:\n%s", cuerpo)
	}
	if strings.Contains(cuerpo, "0 CVEs · cruce parcial") {
		t.Fatalf("cruce parcial no debe ir en la línea del conteo:\n%s", cuerpo)
	}
	aviso := strings.Index(cuerpo, `class="cruce-aviso"`)
	tabla := strings.Index(cuerpo, `class="tabla-cves"`)
	if aviso < 0 || tabla < 0 || aviso > tabla {
		t.Fatalf("el aviso de cruce parcial debe ir antes de la tabla: aviso=%d tabla=%d", aviso, tabla)
	}
	if strings.Contains(cuerpo, "no tienen CPE") {
		t.Fatalf("la falta de CPE no debe mostrarse como cruce parcial: %s", cuerpo)
	}
}

func TestPanelSinProductosFaltantesNoMarcaCruceParcial(t *testing.T) {
	store := &fakePanelStore{
		items:     []watchlist.Item{itemDemo()},
		matches:   watchlist.MatchResult{Total: 0},
		cobertura: &watchlist.Cobertura{Total: 100, SinCPE: 94, SinProducto: 0},
	}
	rec := httptest.NewRecorder()
	nuevoPanelTest(store, &fakePanelSyncer{}).Home(rec,
		httptest.NewRequest(http.MethodGet, "/", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d: %s", rec.Code, rec.Body.String())
	}
	cuerpo := rec.Body.String()
	for _, texto := range []string{
		"0 CVEs podrían afectar tu stack",
		"No hay CVEs que coincidan con tu stack.",
		`aria-label="Ping al día"`,
	} {
		if !strings.Contains(cuerpo, texto) {
			t.Fatalf("falta %q sin productos faltantes: %s", texto, cuerpo)
		}
	}
	if strings.Contains(cuerpo, "Cruce parcial") || strings.Contains(cuerpo, "cruce parcial") ||
		strings.Contains(cuerpo, "no tienen CPE") {
		t.Fatalf("con productos CNA no debe marcar cruce parcial por falta de CPE: %s", cuerpo)
	}
}

func ptrTime(t time.Time) *time.Time { return &t }

func TestPanelSeveridadSinDatoFiltrableYEnBarra(t *testing.T) {
	totales := watchlist.MatchResult{Total: 4, Criticas: 1, SinSeveridad: 3}
	filtrado := watchlist.MatchResult{
		Items:        []watchlist.CVEMatch{{CVEID: "CVE-2026-0003", Severidad: "", Labels: []string{"php"}}},
		Total:        3,
		SinSeveridad: 3,
	}
	store := &fakePanelStore{
		items: []watchlist.Item{itemDemo()}, counts: map[string]int{"uuid-1": 4},
		totals: &totales, matches: filtrado,
	}
	panel := nuevoPanelTest(store, &fakePanelSyncer{})

	rec := httptest.NewRecorder()
	panel.Home(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	cuerpo := rec.Body.String()
	for _, texto := range []string{
		`class="barra-none"`,
		`colspan="75"`,
		`href="/?severidad=SIN_DATO#cves"`,
		"sin severidad",
	} {
		if !strings.Contains(cuerpo, texto) {
			t.Fatalf("falta %q en el resumen:\n%s", texto, cuerpo)
		}
	}

	rec = httptest.NewRecorder()
	panel.Home(rec, httptest.NewRequest(http.MethodGet, "/?severidad=SIN_DATO", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d: %s", rec.Code, rec.Body.String())
	}
	if store.lastFilter.Severidad != watchlist.SeveridadSinDato {
		t.Fatalf("filtro enviado = %q, quiero %q", store.lastFilter.Severidad, watchlist.SeveridadSinDato)
	}
	cuerpo = rec.Body.String()
	for _, texto := range []string{
		"Mostrando 1 de 3 · sin severidad",
		`aria-current="true"`,
		`<span class="sev sev-none">Sin severidad</span>`,
	} {
		if !strings.Contains(cuerpo, texto) {
			t.Fatalf("falta %q en el filtro sin severidad:\n%s", texto, cuerpo)
		}
	}
}

func TestPanelErroresCapitalizadosYSinVoseo(t *testing.T) {
	store := &fakePanelStore{
		createErr: fmt.Errorf("%w: se requiere proveedor y producto, o solo proveedor, o al menos un alias",
			watchlist.ErrValidacion),
		items: []watchlist.Item{itemDemo()},
	}
	rec := httptest.NewRecorder()
	nuevoPanelTest(store, &fakePanelSyncer{}).CrearWatchlist(rec,
		formRequest(http.MethodPost, "/watchlist", url.Values{"label": {"x"}, "return_to": {"/"}}))
	cuerpo := rec.Body.String()
	if !strings.Contains(cuerpo, `<p class="campo-error" id="error-campos" role="alert">Se requiere proveedor`) {
		t.Fatalf("el error de campos debe empezar en mayúscula:\n%s", cuerpo)
	}
	for _, voseo := range []string{"sincronizadas"} {
		if strings.Contains(cuerpo, voseo) {
			t.Fatalf("el panel usa femenino %q:\n%s", voseo, cuerpo)
		}
	}

	rec = httptest.NewRecorder()
	nuevoPanelTest(&fakePanelStore{}, &fakePanelSyncer{}).Home(rec,
		httptest.NewRequest(http.MethodGet, "/?severidad=INVENTADA", nil))
	cuerpo = rec.Body.String()
	if !strings.Contains(cuerpo, "Severidad inválida") || strings.Contains(cuerpo, ">severidad inválida") {
		t.Fatalf("el error de filtro debe empezar en mayúscula:\n%s", cuerpo)
	}

	rec = httptest.NewRecorder()
	nuevaAuthTest().Login(rec, httptest.NewRequest(http.MethodGet, "/login", nil))
	cuerpo = rec.Body.String()
	if !strings.Contains(cuerpo, "Usa la API key") {
		t.Fatalf("login sin copy esperado:\n%s", cuerpo)
	}
	for _, voseo := range []string{
		"Usá", "Completá", "volvés", "Agregá", "Revisá", "Probá",
		"Corregí", "Poné", "reiniciá", "tenés", "usá",
	} {
		if strings.Contains(cuerpo, voseo) {
			t.Fatalf("el login conserva voseo %q:\n%s", voseo, cuerpo)
		}
	}
	rec = httptest.NewRecorder()
	nuevoPanelTest(&fakePanelStore{}, &fakePanelSyncer{}).Home(rec,
		httptest.NewRequest(http.MethodGet, "/", nil))
	cuerpo = rec.Body.String()
	for _, voseo := range []string{
		"Usá", "Completá", "volvés", "Agregá", "Revisá", "Probá",
		"Corregí", "Poné", "reiniciá", "tenés", "usá",
	} {
		if strings.Contains(cuerpo, voseo) {
			t.Fatalf("el panel conserva voseo %q:\n%s", voseo, cuerpo)
		}
	}
}
