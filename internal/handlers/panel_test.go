package handlers

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/fabian/skad/internal/ingest"
	"github.com/fabian/skad/internal/watchlist"
)

type fakePanelStore struct {
	items       []watchlist.Item
	matches     watchlist.MatchResult
	totals      *watchlist.MatchResult
	detalle     watchlist.CVEDetalle
	detalleErr  error
	listErr     error
	matchesErr  error
	hiddenErr   error
	syncErr     error
	createErr   error
	deleteErr   error
	created     watchlist.ItemInput
	deleted     string
	lastFilter  watchlist.PanelFilter
	counts      map[string]int
	run         *watchlist.SyncRun
	scans       []ingest.ScanSummary
	sources     map[string][]ingest.Source
	scansErr    error
	sourcesErr  error
	matchesHits int
}

func (f *fakePanelStore) List(context.Context) ([]watchlist.Item, error) {
	return f.items, f.listErr
}

func (f *fakePanelStore) Create(_ context.Context, input watchlist.ItemInput) (watchlist.Item, error) {
	f.created = input
	return watchlist.Item{Label: input.Label}, f.createErr
}

func (f *fakePanelStore) Delete(_ context.Context, id string) error {
	f.deleted = id
	return f.deleteErr
}

func (f *fakePanelStore) MatchesPanel(_ context.Context, filter watchlist.PanelFilter) (watchlist.MatchResult, error) {
	f.matchesHits++
	f.lastFilter = filter
	if f.totals != nil && filtroPanelSinRestricciones(watchlist.PrepararPanelFilter(filter)) {
		return *f.totals, f.matchesErr
	}
	return f.matches, f.matchesErr
}

func (f *fakePanelStore) DetalleCVE(context.Context, string) (watchlist.CVEDetalle, error) {
	return f.detalle, f.detalleErr
}

func (f *fakePanelStore) ContarMatchesEtiqueta(_ context.Context, id string) (int, error) {
	return f.counts[id], nil
}

func (f *fakePanelStore) ContarCVEsSinProducto(context.Context) (int, error) {
	return 3, f.hiddenErr
}

func (f *fakePanelStore) UltimaSync(context.Context) (*watchlist.SyncRun, error) {
	return f.run, f.syncErr
}

func (f *fakePanelStore) UltimosEscaneos(context.Context) ([]ingest.ScanSummary, error) {
	return f.scans, f.scansErr
}

func (f *fakePanelStore) FuentesHost(_ context.Context, host string) ([]ingest.Source, error) {
	return f.sources[host], f.sourcesErr
}

type fakePanelSyncer struct {
	calls int
	err   error
}

func (f *fakePanelSyncer) Run(context.Context) (int, error) {
	f.calls++
	return 1, f.err
}

func nuevoPanelTest(store *fakePanelStore, syncer *fakePanelSyncer) *PanelHandler {
	return NewPanelHandler(store, syncer, time.UTC, nil)
}

func itemDemo() watchlist.Item {
	return watchlist.Item{ID: "uuid-1", Label: "php", Vendor: "php", Product: "php", Mode: watchlist.ModoExact}
}

func matchDemo() watchlist.CVEMatch {
	fecha := time.Date(2026, 11, 30, 0, 0, 0, 0, time.UTC)
	cvss := 9.8
	return watchlist.CVEMatch{
		CVEID: "CVE-2026-0001", Descripcion: "demo", Severidad: "CRITICAL",
		Fecha: &fecha, CVSS: &cvss, Labels: []string{"php"},
		Matches: []watchlist.Match{{Label: "php", Mode: watchlist.ModoExact, Vendor: "php", Product: "php"}},
	}
}

func TestPanelHomeListaWatchlistYMatches(t *testing.T) {
	store := &fakePanelStore{
		items: []watchlist.Item{itemDemo()},
		matches: watchlist.MatchResult{
			Items: []watchlist.CVEMatch{matchDemo()}, Total: 1, Criticas: 1,
		},
		counts: map[string]int{"uuid-1": 12},
	}
	rec := httptest.NewRecorder()
	nuevoPanelTest(store, &fakePanelSyncer{}).Home(rec, httptest.NewRequest(http.MethodGet, "/", nil))

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d: %s", rec.Code, rec.Body.String())
	}
	cuerpo := rec.Body.String()
	for _, texto := range []string{
		"Tu stack", "php", "CVE-2026-0001", "Crítica", "12 CVEs",
		"Nunca se sincronizó", "Mostrando 1 de 1", "1 CVE afecta tu stack",
	} {
		if !strings.Contains(cuerpo, texto) {
			t.Fatalf("falta %q en el HTML", texto)
		}
	}
}

func TestPanelResumenCuentaSeveridadesYBarra(t *testing.T) {
	store := &fakePanelStore{matches: watchlist.MatchResult{
		Items: []watchlist.CVEMatch{matchDemo()},
		Total: 502, Criticas: 101, Altas: 190, Medias: 188, Bajas: 23,
	}}
	rec := httptest.NewRecorder()
	nuevoPanelTest(store, &fakePanelSyncer{}).Home(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	cuerpo := rec.Body.String()
	for _, texto := range []string{
		"502 CVEs afectan tu stack", `colspan="20"`, `colspan="38"`,
		`colspan="37"`, `colspan="5"`, `aria-label="Filtrar por severidad"`,
	} {
		if !strings.Contains(cuerpo, texto) {
			t.Fatalf("falta %q en el resumen: %s", texto, cuerpo)
		}
	}
}

func TestPanelDesactivado(t *testing.T) {
	rec := httptest.NewRecorder()
	PanelDesactivado(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	if rec.Code != http.StatusNotFound || !strings.Contains(rec.Body.String(), "PANEL_ENABLED=true") {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
	}
}

func TestPanelAltaRedirigeYNormaliza(t *testing.T) {
	store := &fakePanelStore{}
	form := url.Values{
		"label": {" Apache HTTP Server "}, "vendor": {"Apache"},
		"product": {"HTTP_Server"}, "aliases": {"httpd"},
		"return_to": {"/?severidad=HIGH"},
	}
	rec := httptest.NewRecorder()
	nuevoPanelTest(store, &fakePanelSyncer{}).CrearWatchlist(rec,
		formRequest(http.MethodPost, "/watchlist", form))

	if rec.Code != http.StatusSeeOther {
		t.Fatalf("status = %d: %s", rec.Code, rec.Body.String())
	}
	if loc := rec.Header().Get("Location"); loc != "/?severidad=HIGH" {
		t.Fatalf("Location = %q", loc)
	}
	if store.created.Label != " Apache HTTP Server " || store.created.Vendor != "Apache" {
		t.Fatalf("input = %+v", store.created)
	}
}

func TestPanelAltaDuplicadaConservaValores(t *testing.T) {
	store := &fakePanelStore{createErr: watchlist.ErrEtiquetaDuplicada, items: []watchlist.Item{itemDemo()}}
	form := url.Values{"label": {"PHP"}, "return_to": {"/"}}
	rec := httptest.NewRecorder()
	nuevoPanelTest(store, &fakePanelSyncer{}).CrearWatchlist(rec,
		formRequest(http.MethodPost, "/watchlist", form))

	if rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("status = %d: %s", rec.Code, rec.Body.String())
	}
	cuerpo := rec.Body.String()
	for _, texto := range []string{"Ya tenés una etiqueta", `value="PHP"`, `aria-invalid="true"`, `role="alert"`} {
		if !strings.Contains(cuerpo, texto) {
			t.Fatalf("falta %q", texto)
		}
	}
}

func TestReturnToRechazaOpenRedirect(t *testing.T) {
	for _, raw := range []string{"https://evil.test/x", "//evil.test/x", "javascript:alert(1)", "", `/\evil.test/x`} {
		if got := rutaRetorno(raw); got != "/" {
			t.Fatalf("rutaRetorno(%q) = %q, esperado /", raw, got)
		}
	}
	if got := rutaRetorno("/?severidad=HIGH"); got != "/?severidad=HIGH" {
		t.Fatalf("rutaRetorno relativa = %q", got)
	}
}

func TestPanelBajaConfirmacionYBaja(t *testing.T) {
	store := &fakePanelStore{items: []watchlist.Item{itemDemo()}, counts: map[string]int{"uuid-1": 12}}
	panel := nuevoPanelTest(store, &fakePanelSyncer{})

	reqBaja := httptest.NewRequest(http.MethodGet,
		"/watchlist/uuid-1/delete?return_to=%2F%3Fseveridad%3DHIGH", nil)
	reqBaja.SetPathValue("id", "uuid-1")
	rec := httptest.NewRecorder()
	panel.ConfirmarBaja(rec, reqBaja)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "Dejará de ver 12 CVEs") {
		t.Fatalf("status = %d: %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "Cancelar") {
		t.Fatal("falta Cancelar")
	}

	form := url.Values{"return_to": {"/"}}
	rec = httptest.NewRecorder()
	req := formRequest(http.MethodPost, "/watchlist/uuid-1/delete", form)
	req.SetPathValue("id", "uuid-1")
	panel.BorrarWatchlist(rec, req)
	if rec.Code != http.StatusSeeOther || store.deleted != "uuid-1" {
		t.Fatalf("status = %d, deleted = %q", rec.Code, store.deleted)
	}
}

func TestPanelBajaInexistente(t *testing.T) {
	store := &fakePanelStore{deleteErr: watchlist.ErrNoEncontrado}
	req := formRequest(http.MethodPost, "/watchlist/uuid-x/delete", url.Values{"return_to": {"/"}})
	req.SetPathValue("id", "uuid-x")
	rec := httptest.NewRecorder()
	nuevoPanelTest(store, &fakePanelSyncer{}).BorrarWatchlist(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("status = %d", rec.Code)
	}
}

func TestPanelFiltrosYFechaInvalida(t *testing.T) {
	store := &fakePanelStore{matches: watchlist.MatchResult{Total: 0}}
	panel := nuevoPanelTest(store, &fakePanelSyncer{})

	rec := httptest.NewRecorder()
	panel.Home(rec, httptest.NewRequest(http.MethodGet,
		"/?severidad=high&desde=2026-01-01&hasta=2026-12-31", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d: %s", rec.Code, rec.Body.String())
	}
	if store.lastFilter.Severidad != "HIGH" || store.lastFilter.Desde == nil ||
		store.lastFilter.Hasta == nil {
		t.Fatalf("filtro = %+v", store.lastFilter)
	}
	if !store.lastFilter.Desde.Equal(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)) {
		t.Fatalf("desde = %v", store.lastFilter.Desde)
	}
	if !store.lastFilter.Hasta.Equal(time.Date(2026, 12, 31, 23, 59, 59, 999999999, time.UTC)) {
		t.Fatalf("hasta = %v", store.lastFilter.Hasta)
	}
	for _, texto := range []string{
		`name="severidad" value="HIGH"`, `aria-current="true"`,
		`value="2026-01-01"`, `href="/?severidad=CRITICAL&amp;desde=2026-01-01&amp;hasta=2026-12-31#cves"`,
	} {
		if !strings.Contains(rec.Body.String(), texto) {
			t.Fatalf("falta %q en el HTML: %s", texto, rec.Body.String())
		}
	}

	store.matchesHits = 0
	rec = httptest.NewRecorder()
	panel.Home(rec, httptest.NewRequest(http.MethodGet, "/?desde=ayer", nil))
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "desde inválido") {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
	}
	if store.matchesHits != 1 || !filtroPanelSinRestricciones(store.lastFilter) {
		t.Fatalf("solo debía consultar totales sin filtro: hits=%d filtro=%+v",
			store.matchesHits, store.lastFilter)
	}
}

func TestPanelDetalleYMolde(t *testing.T) {
	store := &fakePanelStore{detalle: watchlist.CVEDetalle{
		CVEID: "CVE-2026-0001", Descripcion: "descripción completa", Severidad: "HIGH",
		CVSS: ptrFloat(7.5), CVSSVector: "CVSS:3.1/x",
		Productos: []watchlist.Producto{{Vendor: "php", Product: "php", CPE: "cpe:2.3:a:php:php:1"}},
		Matches:   []watchlist.Match{{Label: "php", Mode: watchlist.ModoAlias, Vendor: "php", Product: "php", Alias: "php"}},
	}}
	rec := httptest.NewRecorder()
	nuevoPanelTest(store, &fakePanelSyncer{}).Detalle(rec, httptest.NewRequest(http.MethodGet,
		"/cves/CVE-2026-0001?return_to=%2F%3Fseveridad%3DHIGH", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d: %s", rec.Code, rec.Body.String())
	}
	cuerpo := rec.Body.String()
	for _, texto := range []string{"CVE-2026-0001", "Alta", "7.5", "por alias", "php/php",
		"descripción completa", "nvd.nist.gov/vuln/detail/CVE-2026-0001", `href="/?severidad=HIGH"`} {
		if !strings.Contains(cuerpo, texto) {
			t.Fatalf("falta %q en el detalle", texto)
		}
	}
}

func TestPanelDetalleExplicaLasMetricasCVSS(t *testing.T) {
	store := &fakePanelStore{detalle: watchlist.CVEDetalle{
		CVEID: "CVE-2026-0001", Descripcion: "demo", Severidad: "CRITICAL",
		CVSS: ptrFloat(9.6), CVSSVector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:H/A:H",
	}}
	rec := httptest.NewRecorder()
	nuevoPanelTest(store, &fakePanelSyncer{}).Detalle(rec, httptest.NewRequest(http.MethodGet,
		"/cves/CVE-2026-0001", nil))
	cuerpo := rec.Body.String()
	for _, texto := range []string{
		"Cómo se explota", "Vector de ataque", "Red", "Complejidad", "Baja",
		"Privilegios", "Ninguno", "Interacción del usuario", "Requerida",
		"Alcance", "Cambia", "Confidencialidad", "Integridad", "Disponibilidad",
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:H/A:H",
	} {
		if !strings.Contains(cuerpo, texto) {
			t.Fatalf("falta %q en las métricas CVSS", texto)
		}
	}
}

func TestPanelDetalleInexistente(t *testing.T) {
	store := &fakePanelStore{detalleErr: watchlist.ErrNoEncontrado}
	rec := httptest.NewRecorder()
	nuevoPanelTest(store, &fakePanelSyncer{}).Detalle(rec,
		httptest.NewRequest(http.MethodGet, "/cves/CVE-0000-0000", nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("status = %d", rec.Code)
	}
}

func TestPanelPaginacionMuestraCursor(t *testing.T) {
	items := make([]watchlist.CVEMatch, 100)
	for i := range items {
		fecha := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC).Add(time.Duration(i) * time.Hour)
		items[i] = watchlist.CVEMatch{
			CVEID:     "CVE-2026-" + strings.Repeat("0", 3) + string(rune('a'+i%26)),
			Severidad: "LOW", Fecha: &fecha, Labels: []string{"php"},
		}
	}
	store := &fakePanelStore{matches: watchlist.MatchResult{Items: items, Total: 150}}
	rec := httptest.NewRecorder()
	nuevoPanelTest(store, &fakePanelSyncer{}).Home(rec, httptest.NewRequest(http.MethodGet, "/", nil))

	cuerpo := rec.Body.String()
	if !strings.Contains(cuerpo, "Mostrando 100 de 150") || !strings.Contains(cuerpo, "Ver más") {
		t.Fatalf("falta contador o Ver más: %s", cuerpo)
	}
	if !strings.Contains(cuerpo, "cursor=") {
		t.Fatal("Ver más no incluye cursor")
	}
	if strings.Contains(cuerpo, ">Anterior</a>") {
		t.Fatal("la página 1 no debe tener enlace Anterior")
	}
}

func TestPanelPagina2MuestraRangoYAnterior(t *testing.T) {
	items := make([]watchlist.CVEMatch, 90)
	for i := range items {
		fecha := time.Date(2026, 1, 2, 0, 0, 0, 0, time.UTC).Add(time.Duration(i) * time.Hour)
		items[i] = watchlist.CVEMatch{
			CVEID:     "CVE-2026-" + strings.Repeat("0", 2) + strconv.Itoa(100+i),
			Severidad: "HIGH", Fecha: &fecha, Labels: []string{"php"},
		}
	}
	cursor := watchlist.CodificarCursorPanel(watchlist.PanelCursor{
		Rank: 3, Fecha: items[0].Fecha, CVEID: "cve-2026-00099", Offset: 100,
	})
	totales := totalesDemo()
	filtrado := watchlist.MatchResult{Items: items, Total: 190, Altas: 190}
	store := &fakePanelStore{totals: &totales, matches: filtrado}
	rec := httptest.NewRecorder()
	nuevoPanelTest(store, &fakePanelSyncer{}).Home(rec,
		httptest.NewRequest(http.MethodGet,
			"/?severidad=HIGH&desde=2026-12-09&hasta=2026-12-10&cursor="+url.QueryEscape(cursor), nil))
	cuerpo := rec.Body.String()
	for _, texto := range []string{
		"Mostrando 101 a 190 de 190 · altas · 2026-12-09 a 2026-12-10",
		`<a class="g" href="/?severidad=HIGH&amp;desde=2026-12-09&amp;hasta=2026-12-10#cves">Anterior</a>`,
	} {
		if !strings.Contains(cuerpo, texto) {
			t.Fatalf("falta %q en la página 2: %s", texto, cuerpo)
		}
	}
	if strings.Contains(cuerpo, "Ver más") {
		t.Fatalf("la página 2 no debe tener Ver más: %s", cuerpo)
	}
}

func TestPanelAltaErrorIncluyeMotivoYEnlaceFormulario(t *testing.T) {
	store := &fakePanelStore{createErr: watchlist.ErrEtiquetaDuplicada, items: []watchlist.Item{itemDemo()}}
	form := url.Values{"label": {"PHP"}, "return_to": {"/"}}
	rec := httptest.NewRecorder()
	nuevoPanelTest(store, &fakePanelSyncer{}).CrearWatchlist(rec,
		formRequest(http.MethodPost, "/watchlist", form))
	if rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("status = %d: %s", rec.Code, rec.Body.String())
	}
	cuerpo := rec.Body.String()
	for _, texto := range []string{
		"No se pudo agregar la etiqueta: Ya tenés una etiqueta con ese nombre",
		`<a href="#alta">Ir al formulario</a>`,
		`<details id="alta" class="alta" open>`,
		`<a class="quitar-filtros ir-stack" href="#tu-stack">Ir a tu stack</a>`,
	} {
		if !strings.Contains(cuerpo, texto) {
			t.Fatalf("falta %q en el HTML: %s", texto, cuerpo)
		}
	}
}

func TestPanelSyncYEnCurso(t *testing.T) {
	store := &fakePanelStore{}
	syncer := &fakePanelSyncer{}
	form := url.Values{"return_to": {"/"}}
	req := formRequest(http.MethodPost, "/panel/sync", form)
	rec := httptest.NewRecorder()
	nuevoPanelTest(store, syncer).Sync(rec, req)
	if rec.Code != http.StatusSeeOther || syncer.calls != 1 {
		t.Fatalf("status = %d, calls = %d", rec.Code, syncer.calls)
	}

	syncer = &fakePanelSyncer{err: ErrSyncEnCurso}
	req = formRequest(http.MethodPost, "/panel/sync", form)
	rec = httptest.NewRecorder()
	nuevoPanelTest(store, syncer).Sync(rec, req)
	if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "Ya hay una sincronización") {
		t.Fatalf("status = %d: %s", rec.Code, rec.Body.String())
	}
}

func TestPanelCSS(t *testing.T) {
	rec := httptest.NewRecorder()
	nuevoPanelTest(&fakePanelStore{}, &fakePanelSyncer{}).CSS(rec,
		httptest.NewRequest(http.MethodGet, "/static/panel.css", nil))
	if rec.Code != http.StatusOK || rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("status = %d, cache = %q", rec.Code, rec.Header().Get("Cache-Control"))
	}
	for _, token := range []string{"--bg-rgb: 5 5 5", "--font-display", "prefers-color-scheme: light"} {
		if !strings.Contains(rec.Body.String(), token) {
			t.Fatalf("el CSS no trae %s", token)
		}
	}
}

func TestPanelErrorDeStore(t *testing.T) {
	store := &fakePanelStore{listErr: errors.New("base caída")}
	rec := httptest.NewRecorder()
	nuevoPanelTest(store, &fakePanelSyncer{}).Home(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("status = %d", rec.Code)
	}
	cuerpo := rec.Body.String()
	if !strings.Contains(cuerpo, "No pude leer la base de datos") ||
		!strings.Contains(cuerpo, "base caída") {
		t.Fatalf("body = %s", cuerpo)
	}
}

func ptrFloat(v float64) *float64 { return &v }

func formRequest(metodo, ruta string, form url.Values) *http.Request {
	req := httptest.NewRequest(metodo, ruta, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	return req
}

func TestPanelVacioYAccesibilidad(t *testing.T) {
	store := &fakePanelStore{matches: watchlist.MatchResult{Items: []watchlist.CVEMatch{matchDemo()}, Total: 1, Criticas: 1}}
	rec := httptest.NewRecorder()
	nuevoPanelTest(store, &fakePanelSyncer{}).Home(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	cuerpo := rec.Body.String()
	for _, texto := range []string{
		"Agregá PHP, Apache o PostgreSQL",
		"<main>", "<h1", `<label for="label">`, `<caption`, `scope="col"`,
	} {
		if !strings.Contains(cuerpo, texto) {
			t.Fatalf("falta %q", texto)
		}
	}
}

func TestPanelSinMatches(t *testing.T) {
	rec := httptest.NewRecorder()
	nuevoPanelTest(&fakePanelStore{}, &fakePanelSyncer{}).Home(rec,
		httptest.NewRequest(http.MethodGet, "/", nil))
	if !strings.Contains(rec.Body.String(), "No hay CVEs que matcheen") {
		t.Fatalf("falta el estado vacío: %s", rec.Body.String())
	}
}

func TestPanelNuevasDesdePanelSince(t *testing.T) {
	since := time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)
	nueva := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	vieja := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	store := &fakePanelStore{matches: watchlist.MatchResult{Items: []watchlist.CVEMatch{
		{CVEID: "CVE-2026-0002", Severidad: "HIGH", Fecha: &nueva, Labels: []string{"php"}},
		{CVEID: "CVE-2026-0001", Severidad: "HIGH", Fecha: &vieja, Labels: []string{"php"}},
	}, Total: 2, Altas: 2}}
	rec := httptest.NewRecorder()
	NewPanelHandler(store, &fakePanelSyncer{}, time.UTC, &since).
		Home(rec, httptest.NewRequest(http.MethodGet, "/", nil))

	cuerpo := rec.Body.String()
	if !strings.Contains(cuerpo, "Nuevas desde el 2026-11-01") {
		t.Fatalf("falta la fila divisoria: %s", cuerpo)
	}
	if strings.Count(cuerpo, "Nuevas desde el") != 1 {
		t.Fatalf("divisoria repetida: %s", cuerpo)
	}
}

func TestPanelFechasEnZonaDelPanel(t *testing.T) {
	tz, err := time.LoadLocation("America/Santiago")
	if err != nil {
		t.Fatalf("LoadLocation: %v", err)
	}
	fecha := time.Date(2026, 1, 1, 2, 0, 0, 0, time.UTC)
	store := &fakePanelStore{matches: watchlist.MatchResult{Items: []watchlist.CVEMatch{
		{CVEID: "CVE-2026-0001", Severidad: "LOW", Fecha: &fecha, Labels: []string{"php"}},
	}, Total: 1}}
	rec := httptest.NewRecorder()
	NewPanelHandler(store, &fakePanelSyncer{}, tz, nil).
		Home(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	if !strings.Contains(rec.Body.String(), "2025-12-31") {
		t.Fatalf("la fecha no se rindió en America/Santiago: %s", rec.Body.String())
	}
}

func TestPanelSeveridadNulaMuestraSinDatos(t *testing.T) {
	store := &fakePanelStore{matches: watchlist.MatchResult{Items: []watchlist.CVEMatch{
		{CVEID: "CVE-2026-0001", Severidad: "", Labels: []string{"php"}},
	}, Total: 1}}
	rec := httptest.NewRecorder()
	nuevoPanelTest(store, &fakePanelSyncer{}).Home(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	cuerpo := rec.Body.String()
	if !strings.Contains(cuerpo, "Sin datos") || !strings.Contains(cuerpo, "sev-none") {
		t.Fatalf("severidad nula mal codificada: %s", cuerpo)
	}
}

func totalesDemo() watchlist.MatchResult {
	return watchlist.MatchResult{
		Items: []watchlist.CVEMatch{matchDemo()},
		Total: 502, Criticas: 101, Altas: 190, Medias: 186, Bajas: 23, SinSeveridad: 2,
	}
}

func titularHTML(cuerpo string) string {
	re := regexp.MustCompile(`<h1 class="display">([^<]*)</h1>`)
	m := re.FindStringSubmatch(cuerpo)
	if len(m) < 2 {
		return ""
	}
	return m[1]
}

func cifrasSeveridadHTML(cuerpo string) []string {
	re := regexp.MustCompile(`class="severidad-num">(\d+)<`)
	matches := re.FindAllStringSubmatch(cuerpo, -1)
	cifras := make([]string, 0, len(matches))
	for _, m := range matches {
		cifras = append(cifras, m[1])
	}
	return cifras
}

func TestPanelFiltroMantieneTitularYCifrasTotales(t *testing.T) {
	totales := totalesDemo()
	filtrado := watchlist.MatchResult{
		Items: []watchlist.CVEMatch{matchDemo()}, Total: 190, Altas: 190,
	}
	panel := nuevoPanelTest(&fakePanelStore{totals: &totales, matches: filtrado}, &fakePanelSyncer{})

	recSin := httptest.NewRecorder()
	panel.Home(recSin, httptest.NewRequest(http.MethodGet, "/", nil))
	recCon := httptest.NewRecorder()
	panel.Home(recCon, httptest.NewRequest(http.MethodGet, "/?severidad=HIGH", nil))

	sinFiltro, conFiltro := recSin.Body.String(), recCon.Body.String()
	if titularHTML(sinFiltro) != "502 CVEs afectan tu stack" ||
		titularHTML(conFiltro) != titularHTML(sinFiltro) {
		t.Fatalf("titulares distintos: sin=%q con=%q",
			titularHTML(sinFiltro), titularHTML(conFiltro))
	}
	cifrasSin, cifrasCon := cifrasSeveridadHTML(sinFiltro), cifrasSeveridadHTML(conFiltro)
	if strings.Join(cifrasSin, ",") != "502,101,190,186,23,2" ||
		strings.Join(cifrasCon, ",") != strings.Join(cifrasSin, ",") {
		t.Fatalf("cifras distintas: sin=%v con=%v", cifrasSin, cifrasCon)
	}
	if !strings.Contains(conFiltro, "Mostrando 1 de 190 · altas") {
		t.Fatalf("contador filtrado incorrecto: %s", conFiltro)
	}
}

func TestPanelFiltroInvalidoMuestraAvisoTotalesReales(t *testing.T) {
	totales := totalesDemo()
	store := &fakePanelStore{totals: &totales}
	rec := httptest.NewRecorder()
	nuevoPanelTest(store, &fakePanelSyncer{}).Home(rec,
		httptest.NewRequest(http.MethodGet, "/?severidad=INVENTADA", nil))

	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d: %s", rec.Code, rec.Body.String())
	}
	cuerpo := rec.Body.String()
	for _, texto := range []string{
		"severidad inválida", "502 CVEs afectan tu stack",
		"Corregí el filtro para ver la lista.",
	} {
		if !strings.Contains(cuerpo, texto) {
			t.Fatalf("falta %q: %s", texto, cuerpo)
		}
	}
	if strings.Contains(cuerpo, `class="tabla-cves"`) {
		t.Fatal("no debe mostrar la tabla con un filtro inválido")
	}
	if store.matchesHits != 1 || !filtroPanelSinRestricciones(store.lastFilter) {
		t.Fatalf("solo debe consultar totales sin filtro: hits=%d filtro=%+v",
			store.matchesHits, store.lastFilter)
	}
}

func TestPanelCifrasSumanTotalConSinSeveridad(t *testing.T) {
	totales := watchlist.MatchResult{
		Total: 5, Criticas: 1, Altas: 1, Medias: 1, Bajas: 1, SinSeveridad: 1,
	}
	store := &fakePanelStore{totals: &totales}
	rec := httptest.NewRecorder()
	nuevoPanelTest(store, &fakePanelSyncer{}).Home(rec,
		httptest.NewRequest(http.MethodGet, "/", nil))
	cuerpo := rec.Body.String()
	if !strings.Contains(cuerpo, `class="punto punto-none"`) ||
		!strings.Contains(cuerpo, "sin severidad") {
		t.Fatalf("falta la cifra sin severidad: %s", cuerpo)
	}
	cifras := cifrasSeveridadHTML(cuerpo)
	if len(cifras) != 6 {
		t.Fatalf("cifras = %v, quiero total y cinco categorías", cifras)
	}
	total, err := strconv.Atoi(cifras[0])
	if err != nil {
		t.Fatalf("total inválido %q: %v", cifras[0], err)
	}
	suma := 0
	for _, cifra := range cifras[1:] {
		n, err := strconv.Atoi(cifra)
		if err != nil {
			t.Fatalf("cifra inválida %q: %v", cifra, err)
		}
		suma += n
	}
	if suma != total {
		t.Fatalf("la suma de cifras (%d) no coincide con el total (%d)", suma, total)
	}
}

func TestPanelEnlaceTodasConservaFechas(t *testing.T) {
	totales := totalesDemo()
	filtrado := watchlist.MatchResult{
		Items: []watchlist.CVEMatch{matchDemo()}, Total: 190, Altas: 190,
	}
	store := &fakePanelStore{totals: &totales, matches: filtrado}
	rec := httptest.NewRecorder()
	nuevoPanelTest(store, &fakePanelSyncer{}).Home(rec,
		httptest.NewRequest(http.MethodGet,
			"/?severidad=HIGH&desde=2026-12-09&hasta=2026-12-10", nil))
	cuerpo := rec.Body.String()
	for _, texto := range []string{
		`href="/?desde=2026-12-09&amp;hasta=2026-12-10#cves"`,
		"Mostrando 1 de 190 · altas · 2026-12-09 a 2026-12-10",
		`<a class="quitar-filtros" href="/#cves">Quitar filtros</a>`,
	} {
		if !strings.Contains(cuerpo, texto) {
			t.Fatalf("falta %q en el HTML: %s", texto, cuerpo)
		}
	}
}

func TestPanelSoloUnAriaCurrent(t *testing.T) {
	for _, ruta := range []string{
		"/", "/?severidad=HIGH", "/?desde=2026-12-09&hasta=2026-12-10",
	} {
		totales := totalesDemo()
		panel := nuevoPanelTest(&fakePanelStore{totals: &totales, matches: totales}, &fakePanelSyncer{})
		rec := httptest.NewRecorder()
		panel.Home(rec, httptest.NewRequest(http.MethodGet, ruta, nil))
		cuerpo := rec.Body.String()
		if n := strings.Count(cuerpo, `aria-current="true"`); n != 1 {
			t.Fatalf("%s: aria-current aparece %d veces", ruta, n)
		}
	}
}

func TestPanelErrorTotalesOmiteResumenBarra(t *testing.T) {
	store := &fakePanelStore{matchesErr: errors.New("base caída")}
	rec := httptest.NewRecorder()
	nuevoPanelTest(store, &fakePanelSyncer{}).Home(rec,
		httptest.NewRequest(http.MethodGet, "/", nil))
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("status = %d", rec.Code)
	}
	cuerpo := rec.Body.String()
	if !strings.Contains(cuerpo, "No se pudieron cargar los CVEs") {
		t.Fatalf("falta el titular de error: %s", cuerpo)
	}
	if strings.Contains(cuerpo, `class="resumen-barra"`) {
		t.Fatalf("no debe mostrar resumen-barra: %s", cuerpo)
	}
}

func TestPanelListaVaciaPorFiltro(t *testing.T) {
	totales := totalesDemo()
	store := &fakePanelStore{totals: &totales, matches: watchlist.MatchResult{Total: 0}}
	rec := httptest.NewRecorder()
	nuevoPanelTest(store, &fakePanelSyncer{}).Home(rec,
		httptest.NewRequest(http.MethodGet, "/?severidad=LOW", nil))
	cuerpo := rec.Body.String()
	if !strings.Contains(cuerpo, "Ningún CVE coincide con el filtro.") ||
		strings.Contains(cuerpo, "No hay CVEs que matcheen tu stack") {
		t.Fatalf("estado vacío filtrado incorrecto: %s", cuerpo)
	}
}

func TestPanelIDsEnMayusculasAlImprimir(t *testing.T) {
	fecha := time.Date(2026, 11, 30, 0, 0, 0, 0, time.UTC)
	store := &fakePanelStore{
		matches: watchlist.MatchResult{Items: []watchlist.CVEMatch{{
			CVEID: "cve-2026-148121", Severidad: "HIGH", Fecha: &fecha,
			Labels: []string{"php"},
		}}, Total: 1, Altas: 1},
		detalle: watchlist.CVEDetalle{
			CVEID: "cve-2026-148121", Descripcion: "demo", Severidad: "HIGH",
		},
	}
	panel := nuevoPanelTest(store, &fakePanelSyncer{})
	rec := httptest.NewRecorder()
	panel.Home(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	cuerpo := rec.Body.String()
	if !strings.Contains(cuerpo, ">CVE-2026-148121</a>") ||
		!strings.Contains(cuerpo, `href="/cves/cve-2026-148121?return_to=`) {
		t.Fatalf("ID de tabla mal formateado: %s", cuerpo)
	}

	rec = httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/cves/cve-2026-148121", nil)
	req.SetPathValue("cve_id", "cve-2026-148121")
	panel.Detalle(rec, req)
	cuerpo = rec.Body.String()
	for _, texto := range []string{
		"<title>CVE-2026-148121 · Panel CVEs</title>",
		`<h1 class="display display-cve">CVE-2026-148121</h1>`,
		`href="https://nvd.nist.gov/vuln/detail/CVE-2026-148121"`,
	} {
		if !strings.Contains(cuerpo, texto) {
			t.Fatalf("falta %q en el detalle: %s", texto, cuerpo)
		}
	}
}

func TestPanelPingAsset(t *testing.T) {
	panel := &PanelHandler{}
	nombres := []string{
		"ping-isotipo.svg", "ping-al-dia.svg", "ping-tranquilo.svg",
		"ping-alerta.svg", "ping-escaneando.svg",
	}
	for _, nombre := range nombres {
		esperado, err := os.ReadFile(filepath.Join("static", "ping", nombre))
		if err != nil {
			t.Fatalf("leer asset %s: %v", nombre, err)
		}
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/static/ping/"+nombre, nil)
		req.SetPathValue("archivo", nombre)
		panel.PingAsset(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("%s status = %d", nombre, rec.Code)
		}
		if got := rec.Header().Get("Content-Type"); got != "image/svg+xml" {
			t.Fatalf("%s Content-Type = %q", nombre, got)
		}
		if !bytes.Equal(rec.Body.Bytes(), esperado) {
			t.Fatalf("%s devolvió bytes distintos al archivo", nombre)
		}
	}

	for _, nombre := range []string{"", "otro.svg", "ping.svg", "../panel.css"} {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/static/ping/"+nombre, nil)
		req.SetPathValue("archivo", nombre)
		panel.PingAsset(rec, req)
		if rec.Code != http.StatusNotFound {
			t.Fatalf("%q status = %d, esperado 404", nombre, rec.Code)
		}
	}
}

func TestPanelPingAnimo(t *testing.T) {
	casos := []struct {
		nombre  string
		totales watchlist.MatchResult
		archivo string
		alt     string
	}{
		{"critica", watchlist.MatchResult{Total: 1, Criticas: 1}, "ping-alerta.svg", "Ping en alerta"},
		{"alta", watchlist.MatchResult{Total: 1, Altas: 1}, "ping-alerta.svg", "Ping en alerta"},
		{"media", watchlist.MatchResult{Total: 1, Medias: 1}, "ping-tranquilo.svg", "Ping tranquilo"},
		{"baja", watchlist.MatchResult{Total: 1, Bajas: 1}, "ping-tranquilo.svg", "Ping tranquilo"},
		{"sin severidad", watchlist.MatchResult{Total: 1, SinSeveridad: 1}, "ping-tranquilo.svg", "Ping tranquilo"},
		{"sin cves", watchlist.MatchResult{}, "ping-al-dia.svg", "Ping al día"},
	}
	for _, caso := range casos {
		t.Run(caso.nombre, func(t *testing.T) {
			store := &fakePanelStore{matches: caso.totales}
			panel := nuevoPanelTest(store, &fakePanelSyncer{})
			vista, err := panel.construirHome(context.Background(), watchlist.PanelFilter{}, "/", panelForm{}, map[string]string{})
			if err != nil {
				t.Fatalf("construirHome: %v", err)
			}
			if vista.PingArchivo != caso.archivo || vista.PingAlt != caso.alt {
				t.Fatalf("Ping = %q / %q, esperado %q / %q",
					vista.PingArchivo, vista.PingAlt, caso.archivo, caso.alt)
			}
		})
	}

	store := &fakePanelStore{matchesErr: errors.New("base caída")}
	panel := nuevoPanelTest(store, &fakePanelSyncer{})
	vista, err := panel.construirHome(context.Background(), watchlist.PanelFilter{}, "/", panelForm{}, map[string]string{})
	if err == nil {
		t.Fatal("esperaba error de totales")
	}
	if !vista.TotalesError || vista.PingArchivo != "" || vista.PingAlt != "" {
		t.Fatalf("error de totales: TotalError=%v Ping=%q/%q",
			vista.TotalesError, vista.PingArchivo, vista.PingAlt)
	}
}

func TestPanelHomeMuestraPing(t *testing.T) {
	casos := []struct {
		nombre  string
		totales watchlist.MatchResult
		archivo string
		alt     string
	}{
		{"alerta", watchlist.MatchResult{Total: 1, Criticas: 1}, "ping-alerta.svg", "Ping en alerta"},
		{"tranquilo", watchlist.MatchResult{Total: 1, Medias: 1}, "ping-tranquilo.svg", "Ping tranquilo"},
		{"al dia", watchlist.MatchResult{}, "ping-al-dia.svg", "Ping al día"},
	}
	for _, caso := range casos {
		t.Run(caso.nombre, func(t *testing.T) {
			store := &fakePanelStore{matches: caso.totales}
			rec := httptest.NewRecorder()
			nuevoPanelTest(store, &fakePanelSyncer{}).Home(rec, httptest.NewRequest(http.MethodGet, "/", nil))
			if rec.Code != http.StatusOK {
				t.Fatalf("status = %d: %s", rec.Code, rec.Body.String())
			}
			cuerpo := rec.Body.String()
			for _, texto := range []string{
				`class="resumen-ping"`,
				`src="/static/ping/` + caso.archivo + `"`,
				`alt="` + caso.alt + `"`,
				`width="96"`, `height="101"`,
			} {
				if !strings.Contains(cuerpo, texto) {
					t.Fatalf("falta %q en el resumen: %s", texto, cuerpo)
				}
			}
			if strings.Contains(cuerpo, "style=") {
				t.Fatalf("el resumen usa estilos inline: %s", cuerpo)
			}
		})
	}

	store := &fakePanelStore{matchesErr: errors.New("base caída")}
	rec := httptest.NewRecorder()
	nuevoPanelTest(store, &fakePanelSyncer{}).Home(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("status = %d, esperado 500", rec.Code)
	}
	if strings.Contains(rec.Body.String(), `class="resumen-ping"`) {
		t.Fatalf("no debía mostrar ánimo con error de totales: %s", rec.Body.String())
	}
}

func TestPanelPingIsotipo(t *testing.T) {
	store := &fakePanelStore{
		items:   []watchlist.Item{itemDemo()},
		matches: watchlist.MatchResult{Total: 0},
		detalle: watchlist.CVEDetalle{CVEID: "CVE-2026-0001", Descripcion: "demo"},
		counts:  map[string]int{"uuid-1": 0},
	}
	panel := nuevoPanelTest(store, &fakePanelSyncer{})

	rec := httptest.NewRecorder()
	panel.Home(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("Home status = %d: %s", rec.Code, rec.Body.String())
	}
	assertIsotipoCabecera(t, "Home", rec.Body.String())

	rec = httptest.NewRecorder()
	panel.Detalle(rec, httptest.NewRequest(http.MethodGet, "/cves/CVE-2026-0001", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("Detalle status = %d: %s", rec.Code, rec.Body.String())
	}
	assertIsotipoCabecera(t, "Detalle", rec.Body.String())

	req := httptest.NewRequest(http.MethodGet, "/watchlist/uuid-1/delete", nil)
	req.SetPathValue("id", "uuid-1")
	rec = httptest.NewRecorder()
	panel.ConfirmarBaja(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("Baja status = %d: %s", rec.Code, rec.Body.String())
	}
	assertIsotipoCabecera(t, "Baja", rec.Body.String())
}

func assertIsotipoCabecera(t *testing.T, vista, cuerpo string) {
	t.Helper()
	for _, texto := range []string{
		`class="brand-mark"`,
		`src="/static/ping/ping-isotipo.svg"`,
		`alt=""`,
		`width="28"`, `height="29"`,
	} {
		if !strings.Contains(cuerpo, texto) {
			t.Fatalf("%s: falta %q del isotipo en la cabecera", vista, texto)
		}
	}
}
