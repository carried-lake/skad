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

func TestPanelFiltroFechaChileNoRetrocede(t *testing.T) {
	tz, err := time.LoadLocation("America/Santiago")
	if err != nil {
		t.Fatalf("LoadLocation: %v", err)
	}
	store := &fakePanelStore{
		items:   []watchlist.Item{itemDemo()},
		matches: watchlist.MatchResult{Total: 0},
	}
	panel := NewPanelHandler(store, &fakePanelSyncer{}, tz, nil, 0)
	rec := httptest.NewRecorder()
	panel.Home(rec, httptest.NewRequest(http.MethodGet,
		"/?severidad=HIGH&desde=2026-12-09&hasta=2026-12-10", nil))

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d: %s", rec.Code, rec.Body.String())
	}
	wantDesde := time.Date(2026, 12, 9, 0, 0, 0, 0, tz).UTC()
	wantHasta := time.Date(2026, 12, 10, 23, 59, 59, 999999999, tz).UTC()
	if store.lastFilter.Desde == nil || !store.lastFilter.Desde.Equal(wantDesde) {
		t.Fatalf("desde = %v, quiero %v", store.lastFilter.Desde, wantDesde)
	}
	if store.lastFilter.Hasta == nil || !store.lastFilter.Hasta.Equal(wantHasta) {
		t.Fatalf("hasta = %v, quiero %v", store.lastFilter.Hasta, wantHasta)
	}
	cuerpo := rec.Body.String()
	for _, want := range []string{`value="2026-12-09"`, `value="2026-12-10"`} {
		if !strings.Contains(cuerpo, want) {
			t.Fatalf("falta %q en el HTML: %s", want, cuerpo)
		}
	}
}

func TestPanelAltaErrorConservaReturnTo(t *testing.T) {
	store := &fakePanelStore{
		createErr: watchlist.ErrEtiquetaDuplicada,
		items:     []watchlist.Item{itemDemo()},
	}
	form := url.Values{"label": {"PHP"}, "return_to": {"/?severidad=HIGH"}}
	rec := httptest.NewRecorder()
	nuevoPanelTest(store, &fakePanelSyncer{}).CrearWatchlist(rec,
		formRequest(http.MethodPost, "/watchlist", form))

	if rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("status = %d: %s", rec.Code, rec.Body.String())
	}
	cuerpo := rec.Body.String()
	if !strings.Contains(cuerpo, `name="return_to" value="/?severidad=HIGH"`) {
		t.Fatalf("no conserva el return_to original: %s", cuerpo)
	}
	if strings.Contains(cuerpo, `value="/watchlist"`) {
		t.Fatalf("no debe usar /watchlist como return_to: %s", cuerpo)
	}
}

func TestPanelRedirigeWatchlistGET(t *testing.T) {
	rec := httptest.NewRecorder()
	nuevoPanelTest(&fakePanelStore{}, &fakePanelSyncer{}).RedirigirWatchlist(rec,
		httptest.NewRequest(http.MethodGet, "/watchlist", nil))
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/" {
		t.Fatalf("status = %d, Location = %q", rec.Code, rec.Header().Get("Location"))
	}
}

func TestPanelFiltrosInvalidosConservanStack(t *testing.T) {
	for _, ruta := range []string{"/?severidad=INVENTADA", "/?cursor=basura"} {
		t.Run(ruta, func(t *testing.T) {
			store := &fakePanelStore{
				items:   []watchlist.Item{itemDemo()},
				counts:  map[string]int{"uuid-1": 3},
				matches: watchlist.MatchResult{Total: 0},
			}
			rec := httptest.NewRecorder()
			nuevoPanelTest(store, &fakePanelSyncer{}).Home(rec,
				httptest.NewRequest(http.MethodGet, ruta, nil))
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("status = %d: %s", rec.Code, rec.Body.String())
			}
			cuerpo := rec.Body.String()
			if !strings.Contains(cuerpo, "Tu stack") || !strings.Contains(cuerpo, "php") {
				t.Fatalf("no muestra el stack existente: %s", cuerpo)
			}
			if strings.Contains(cuerpo, "Agrega PHP, Apache o PostgreSQL") {
				t.Fatalf("presenta el stack como vacío: %s", cuerpo)
			}
			if store.matchesHits != 1 || !filtroPanelSinRestricciones(store.lastFilter) {
				t.Fatalf("solo debe consultar totales sin filtro: hits=%d filtro=%+v",
					store.matchesHits, store.lastFilter)
			}
			if !strings.Contains(cuerpo, "Corrige el filtro para ver la lista.") {
				t.Fatalf("falta el aviso de filtro inválido: %s", cuerpo)
			}
		})
	}
}

func TestPanelRangoFechasInvertido(t *testing.T) {
	store := &fakePanelStore{matches: watchlist.MatchResult{Total: 0}}
	rec := httptest.NewRecorder()
	nuevoPanelTest(store, &fakePanelSyncer{}).Home(rec,
		httptest.NewRequest(http.MethodGet, "/?desde=2026-12-10&hasta=2026-12-09", nil))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d: %s", rec.Code, rec.Body.String())
	}
	cuerpo := rec.Body.String()
	for _, want := range []string{
		"Rango de fechas inválido", `value="2026-12-10"`, `value="2026-12-09"`,
	} {
		if !strings.Contains(cuerpo, want) {
			t.Fatalf("falta %q en el HTML: %s", want, cuerpo)
		}
	}
	if store.matchesHits != 1 || !filtroPanelSinRestricciones(store.lastFilter) {
		t.Fatalf("solo debe consultar totales sin filtro: hits=%d filtro=%+v",
			store.matchesHits, store.lastFilter)
	}
}

func TestPanelAliasEnConflictoVisible(t *testing.T) {
	store := &fakePanelStore{
		createErr: fmt.Errorf("%w: %q ya es una etiqueta de tu stack",
			watchlist.ErrValidacion, "php8"),
		items: []watchlist.Item{itemDemo()},
	}
	form := url.Values{"label": {"PHP"}, "aliases": {"php8"}, "return_to": {"/"}}
	rec := httptest.NewRecorder()
	nuevoPanelTest(store, &fakePanelSyncer{}).CrearWatchlist(rec,
		formRequest(http.MethodPost, "/watchlist", form))
	if rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("status = %d: %s", rec.Code, rec.Body.String())
	}
	cuerpo := rec.Body.String()
	idx := strings.Index(cuerpo, `id="error-label"`)
	if idx < 0 {
		t.Fatalf("falta el error del campo etiqueta: %s", cuerpo)
	}
	fin := idx + 240
	if fin > len(cuerpo) {
		fin = len(cuerpo)
	}
	visible := cuerpo[idx:fin]
	if !strings.Contains(visible, "ya es una etiqueta de tu stack") ||
		!strings.Contains(visible, "php8") {
		t.Fatalf("el motivo no se muestra en el campo: %s", visible)
	}
}

func TestPanelDetalleInexistenteHTML(t *testing.T) {
	store := &fakePanelStore{detalleErr: watchlist.ErrNoEncontrado}
	req := httptest.NewRequest(http.MethodGet, "/cves/CVE-0000-0000", nil)
	req.SetPathValue("cve_id", "CVE-0000-0000")
	rec := httptest.NewRecorder()
	nuevoPanelTest(store, &fakePanelSyncer{}).Detalle(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("status = %d", rec.Code)
	}
	if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/html") {
		t.Fatalf("Content-Type = %q, quiero HTML", ct)
	}
	cuerpo := rec.Body.String()
	for _, want := range []string{"<!doctype html>", "CVE no encontrado", "CVE-0000-0000"} {
		if !strings.Contains(cuerpo, want) {
			t.Fatalf("falta %q en el HTML 404: %s", want, cuerpo)
		}
	}
	if strings.Contains(cuerpo, "404 page not found") {
		t.Fatalf("no debe ser texto plano de http.NotFound: %s", cuerpo)
	}
	if strings.Contains(cuerpo, `class="banner"`) || strings.Contains(cuerpo, "CVE no encontrado</p>") {
		t.Fatalf("el detalle inexistente no debe repetir el mensaje en un banner: %s", cuerpo)
	}
	if !strings.Contains(cuerpo, `href="/#cves"`) {
		t.Fatalf("el enlace de vuelta debe bajar a la lista: %s", cuerpo)
	}
}

func TestPanelSyncMuestraResultado(t *testing.T) {
	store := &fakePanelStore{matches: watchlist.MatchResult{Total: 0}}
	syncer := &fakePanelSyncer{}
	panel := nuevoPanelTest(store, syncer)
	form := url.Values{"return_to": {"/?severidad=HIGH"}}
	rec := httptest.NewRecorder()
	panel.Sync(rec, formRequest(http.MethodPost, "/panel/sync", form))
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("status = %d", rec.Code)
	}
	esperarSyncPanel(t, panel)
	if syncer.calls != 1 {
		t.Fatalf("calls = %d", syncer.calls)
	}
	estado := rec.Header().Get("Location")
	rec = httptest.NewRecorder()
	panel.SyncStatus(rec, httptest.NewRequest(http.MethodGet, estado, nil))
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("status tras sync = %d: %s", rec.Code, rec.Body.String())
	}
	loc := rec.Header().Get("Location")
	u, err := url.Parse(loc)
	if err != nil {
		t.Fatalf("Location inválida %q: %v", loc, err)
	}
	q := u.Query()
	if q.Get("severidad") != "HIGH" || q.Get("aviso") != "sync-ok" ||
		q.Get("nuevos") != "0" || q.Get("stack") != "0" {
		t.Fatalf("Location = %q", loc)
	}

	rec = httptest.NewRecorder()
	panel.Home(rec, httptest.NewRequest(http.MethodGet, loc, nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("home tras sync status = %d: %s", rec.Code, rec.Body.String())
	}
	cuerpo := rec.Body.String()
	for _, want := range []string{
		"Sincronización de CVEs completada: 0 nuevos · 0 nuevos en tu stack",
		`aria-describedby="sync-note"`,
		`id="sync-note"`,
		"Puede tardar unos minutos",
	} {
		if !strings.Contains(cuerpo, want) {
			t.Fatalf("falta %q en el HTML: %s", want, cuerpo)
		}
	}
	if strings.Index(cuerpo, `id="sync-note"`) > strings.Index(cuerpo, `<main>`) {
		t.Fatalf("la nota de sync debe estar junto al botón en la cabecera: %s", cuerpo)
	}
}
