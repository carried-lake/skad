package handlers

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/fabian/api-noticias-y-cves/internal/ingest"
	"github.com/fabian/api-noticias-y-cves/internal/watchlist"
)

type fakePanelStore struct {
	items       []watchlist.Item
	matches     watchlist.MatchResult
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
	for _, texto := range []string{"Tu stack", "php", "CVE-2026-0001", "CRÍTICA", "12 CVEs", "Nunca se sincronizó", "Mostrando 1 de 1"} {
		if !strings.Contains(cuerpo, texto) {
			t.Fatalf("falta %q en el HTML", texto)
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
	for _, texto := range []string{`value="HIGH" selected`, `value="2026-01-01"`} {
		if !strings.Contains(rec.Body.String(), texto) {
			t.Fatalf("falta %q en el HTML", texto)
		}
	}

	store.matchesHits = 0
	rec = httptest.NewRecorder()
	panel.Home(rec, httptest.NewRequest(http.MethodGet, "/?desde=ayer", nil))
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "desde inválido") {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
	}
	if store.matchesHits != 0 {
		t.Fatal("no debía consultar matches con una fecha inválida")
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
	for _, texto := range []string{"CVE-2026-0001", "ALTA", "7.5", "por alias", "php/php",
		"descripción completa", "nvd.nist.gov/vuln/detail/CVE-2026-0001", `href="/?severidad=HIGH"`} {
		if !strings.Contains(cuerpo, texto) {
			t.Fatalf("falta %q en el detalle", texto)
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
	if !strings.Contains(rec.Body.String(), "--sev-critical-bg") {
		t.Fatal("el CSS no trae los tokens de severidad")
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
		"<main>", "<h1>", `<label for="label">`, `<caption>`, `scope="col"`,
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
	if !strings.Contains(cuerpo, "SIN DATOS") || !strings.Contains(cuerpo, "sev-none") {
		t.Fatalf("severidad nula mal codificada: %s", cuerpo)
	}
}
