package handlers

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/fabian/skad/internal/ingest"
	"github.com/fabian/skad/internal/watchlist"
)

func TestPanelMaquinasListaYOrden(t *testing.T) {
	ahora := time.Now()
	store := &fakePanelStore{
		scans: []ingest.ScanSummary{
			{Host: "ci-web-01", ScannedAt: ahora.Add(-2 * time.Hour), Mapped: 7, Unmapped: 3,
				OSName: "Ubuntu", OSVersion: "24.04"},
			{Host: "ci-db-01", ScannedAt: ahora.Add(-time.Hour), Mapped: 2, Unmapped: 1},
		},
		matchesPorHost: map[string]watchlist.MatchResult{
			"ci-web-01": {Total: 5, Criticas: 1, Altas: 2},
			"ci-db-01":  {Total: 3},
		},
	}
	rec := httptest.NewRecorder()
	nuevoPanelTest(store, &fakePanelSyncer{}).Maquinas(rec,
		httptest.NewRequest(http.MethodGet, "/maquinas", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d: %s", rec.Code, rec.Body.String())
	}
	cuerpo := rec.Body.String()
	for _, texto := range []string{
		"<h1", "Máquinas", "ci-web-01", "ci-db-01", "Ubuntu 24.04", "SO no informado",
		"7 mapeados", "3 sin mapear", "5 CVEs", `href="/maquinas/ci-web-01"`,
		"hace 2 h", "hace 1 h",
	} {
		if !strings.Contains(cuerpo, texto) {
			t.Fatalf("falta %q en el listado: %s", texto, cuerpo)
		}
	}
	if strings.Index(cuerpo, "ci-db-01") > strings.Index(cuerpo, "ci-web-01") {
		t.Fatalf("el host más reciente debe ir primero: %s", cuerpo)
	}
	if len(store.hostFilters) != 2 || store.hostFilters[0] == store.hostFilters[1] {
		t.Fatalf("filtros por host = %v", store.hostFilters)
	}
}

func TestPanelMaquinasConteosSoloDelHost(t *testing.T) {
	ahora := time.Now()
	store := &fakePanelStore{
		scans: []ingest.ScanSummary{
			{Host: "ci-web-01", ScannedAt: ahora.Add(-time.Hour), Mapped: 1, Unmapped: 0},
			{Host: "ci-db-01", ScannedAt: ahora.Add(-2 * time.Hour), Mapped: 1, Unmapped: 0},
		},
		matchesPorHost: map[string]watchlist.MatchResult{
			"ci-web-01": {Total: 1, Criticas: 1},
			"ci-db-01":  {Total: 2, Altas: 2},
		},
	}
	rec := httptest.NewRecorder()
	nuevoPanelTest(store, &fakePanelSyncer{}).Maquinas(rec,
		httptest.NewRequest(http.MethodGet, "/maquinas", nil))
	cuerpo := rec.Body.String()
	for _, texto := range []string{
		"1 CVE · 1 crítica · 0 altas", "2 CVEs · 0 críticas · 2 altas",
	} {
		if !strings.Contains(cuerpo, texto) {
			t.Fatalf("falta %q en los conteos: %s", texto, cuerpo)
		}
	}
	if len(store.hostFilters) != 2 {
		t.Fatalf("debe consultar cada host por separado: %v", store.hostFilters)
	}
}

func TestPanelMaquinasV3UsaHallazgos(t *testing.T) {
	ahora := time.Now()
	store := &fakePanelStore{
		scans: []ingest.ScanSummary{{
			Host: "ci-web-01", ScannedAt: ahora, ContractVersion: 3,
			Mapped: 1, Unmapped: 0, OSName: "Ubuntu", OSVersion: "24.04",
		}},
		matchesPorHost: map[string]watchlist.MatchResult{
			"ci-web-01": {Total: 99, Criticas: 99},
		},
		hallazgosPorHost: map[string][]ingest.Finding{
			"ci-web-01": {
				{Key: "k1", CVEID: "CVE-1", Service: "apache2", Version: "2.4.62-1",
					Severity: "CRÍTICA", Evidence: "e"},
				{Key: "k2", CVEID: "CVE-2", Service: "apache2", Version: "2.4.62-1",
					Severity: "ALTA", Evidence: "e"},
			},
		},
	}
	rec := httptest.NewRecorder()
	nuevoPanelTest(store, &fakePanelSyncer{}).Maquinas(rec,
		httptest.NewRequest(http.MethodGet, "/maquinas", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d: %s", rec.Code, rec.Body.String())
	}
	cuerpo := rec.Body.String()
	if !strings.Contains(cuerpo, "2 hallazgos · 1 crítica · 1 alta") {
		t.Fatalf("falta conteo de hallazgos: %s", cuerpo)
	}
	if strings.Contains(cuerpo, "99 CVEs") {
		t.Fatalf("no debe usar el matching por producto: %s", cuerpo)
	}
	if store.matchesHits != 0 {
		t.Fatalf("MatchesPanel se llamó %d veces para un host v3", store.matchesHits)
	}
	if store.hallazgosHits != 1 || store.hallazgosHost != "ci-web-01" {
		t.Fatalf("HallazgosHost hits/host = %d/%q", store.hallazgosHits, store.hallazgosHost)
	}
}

func TestPanelMaquinasV3SinHallazgos(t *testing.T) {
	store := &fakePanelStore{
		scans: []ingest.ScanSummary{{
			Host: "ci-web-01", ScannedAt: time.Now(), ContractVersion: 3,
		}},
		matchesPorHost: map[string]watchlist.MatchResult{
			"ci-web-01": {Total: 5, Criticas: 2},
		},
	}
	rec := httptest.NewRecorder()
	nuevoPanelTest(store, &fakePanelSyncer{}).Maquinas(rec,
		httptest.NewRequest(http.MethodGet, "/maquinas", nil))
	cuerpo := rec.Body.String()
	if !strings.Contains(cuerpo, "0 hallazgos · 0 críticas · 0 altas") {
		t.Fatalf("falta conteo vacío de hallazgos: %s", cuerpo)
	}
	if strings.Contains(cuerpo, "5 CVEs") || store.matchesHits != 0 {
		t.Fatalf("un v3 sin hallazgos no debe caer a matches: %s", cuerpo)
	}
}

func TestPanelMaquinasV2MantieneMatches(t *testing.T) {
	store := &fakePanelStore{
		scans: []ingest.ScanSummary{{
			Host: "ci-srv-v2", ScannedAt: time.Now(), ContractVersion: 2,
		}},
		matchesPorHost: map[string]watchlist.MatchResult{
			"ci-srv-v2": {Total: 2, Criticas: 0, Altas: 2},
		},
	}
	rec := httptest.NewRecorder()
	nuevoPanelTest(store, &fakePanelSyncer{}).Maquinas(rec,
		httptest.NewRequest(http.MethodGet, "/maquinas", nil))
	cuerpo := rec.Body.String()
	if !strings.Contains(cuerpo, "2 CVEs · 0 críticas · 2 altas") {
		t.Fatalf("falta conteo de matches v2: %s", cuerpo)
	}
	if store.hallazgosHits != 0 || store.matchesHits != 1 {
		t.Fatalf("v2 usó hallazgos=%d matches=%d", store.hallazgosHits, store.matchesHits)
	}
}

func TestPanelMaquinasVacio(t *testing.T) {
	rec := httptest.NewRecorder()
	nuevoPanelTest(&fakePanelStore{}, &fakePanelSyncer{}).Maquinas(rec,
		httptest.NewRequest(http.MethodGet, "/maquinas", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d", rec.Code)
	}
	cuerpo := rec.Body.String()
	for _, texto := range []string{"Todavía no hay máquinas escaneadas", "POST /api/scans"} {
		if !strings.Contains(cuerpo, texto) {
			t.Fatalf("falta %q en el estado vacío: %s", texto, cuerpo)
		}
	}
	if strings.Contains(cuerpo, "<table") || strings.Contains(cuerpo, `href="/maquinas/`) {
		t.Fatalf("no debe mostrar tabla ni enlaces de host: %s", cuerpo)
	}
}

func TestPanelMaquinasErrorStore(t *testing.T) {
	store := &fakePanelStore{scansErr: errors.New("base caída")}
	rec := httptest.NewRecorder()
	nuevoPanelTest(store, &fakePanelSyncer{}).Maquinas(rec,
		httptest.NewRequest(http.MethodGet, "/maquinas", nil))
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("status = %d, esperado 500", rec.Code)
	}
	cuerpo := rec.Body.String()
	for _, texto := range []string{`role="alert"`, "base caída", "<details"} {
		if !strings.Contains(cuerpo, texto) {
			t.Fatalf("falta %q en el error: %s", texto, cuerpo)
		}
	}

	store = &fakePanelStore{
		scans:      []ingest.ScanSummary{{Host: "ci-web-01", ScannedAt: time.Now()}},
		matchesErr: errors.New("caída de matches"),
	}
	rec = httptest.NewRecorder()
	nuevoPanelTest(store, &fakePanelSyncer{}).Maquinas(rec,
		httptest.NewRequest(http.MethodGet, "/maquinas", nil))
	if rec.Code != http.StatusInternalServerError || !strings.Contains(rec.Body.String(), "caída de matches") {
		t.Fatalf("error de matches: status = %d, body = %s", rec.Code, rec.Body.String())
	}
}

func TestPanelAccesibilidadMaquinas(t *testing.T) {
	ahora := time.Now()
	store := &fakePanelStore{
		scans: []ingest.ScanSummary{{
			Host: "ci-web-01", ScannedAt: ahora, Mapped: 1, Unmapped: 0,
			OSName: "Ubuntu", OSVersion: "24.04",
		}},
		matchesPorHost: map[string]watchlist.MatchResult{"ci-web-01": {Total: 1}},
		maquinaDetalles: map[string]ingest.ScanDetail{
			"ci-web-01": {
				ScanSummary: ingest.ScanSummary{
					Host: "ci-web-01", ScannedAt: ahora, OSName: "Ubuntu", OSVersion: "24.04",
				},
				Services: []ingest.Service{{Name: "apache2", Kind: "systemd",
					CPE: &ingest.CPE{Vendor: "apache", Product: "http_server"}}},
			},
		},
		matches: watchlist.MatchResult{Items: []watchlist.CVEMatch{matchDemo()}, Total: 1, Criticas: 1},
	}
	panel := nuevoPanelTest(store, &fakePanelSyncer{})

	listado := httptest.NewRecorder()
	panel.Maquinas(listado, httptest.NewRequest(http.MethodGet, "/maquinas", nil))
	detalle := requestMaquina(panel, "ci-web-01")

	for nombre, cuerpo := range map[string]string{
		"listado": listado.Body.String(), "detalle": detalle.Body.String(),
	} {
		if strings.Count(cuerpo, "<h1") != 1 {
			t.Fatalf("%s: h1 aparece %d veces", nombre, strings.Count(cuerpo, "<h1"))
		}
		if strings.Count(cuerpo, "<script") != 1 ||
			!strings.Contains(cuerpo, `<script src="/static/panel-live.js" defer></script>`) ||
			strings.Contains(cuerpo, "<script>") || strings.Contains(cuerpo, "style=") {
			t.Fatalf("%s: solo debe cargar panel-live.js externo y sin estilos inline", nombre)
		}
		for _, token := range []string{"<caption", `scope="col"`, `scope="row"`, `aria-current="page"`} {
			if !strings.Contains(cuerpo, token) {
				t.Fatalf("%s: falta %q", nombre, token)
			}
		}
	}
}

func TestPanelMaquinasNav(t *testing.T) {
	store := &fakePanelStore{matches: watchlist.MatchResult{Total: 0}}
	rec := httptest.NewRecorder()
	nuevoPanelTest(store, &fakePanelSyncer{}).Home(rec,
		httptest.NewRequest(http.MethodGet, "/", nil))
	cuerpo := rec.Body.String()
	if !strings.Contains(cuerpo, `href="/maquinas"`) ||
		!strings.Contains(cuerpo, `href="/" aria-current="page">Panel</a>`) ||
		strings.Contains(cuerpo, `href="/maquinas" aria-current="page"`) {
		t.Fatalf("nav del panel incorrecta: %s", cuerpo)
	}

	rec = httptest.NewRecorder()
	nuevoPanelTest(store, &fakePanelSyncer{}).Maquinas(rec,
		httptest.NewRequest(http.MethodGet, "/maquinas", nil))
	cuerpo = rec.Body.String()
	if !strings.Contains(cuerpo, `href="/maquinas" aria-current="page">Máquinas</a>`) ||
		strings.Contains(cuerpo, `href="/" aria-current="page"`) {
		t.Fatalf("nav de máquinas incorrecta: %s", cuerpo)
	}
}

func TestPanelMaquinasResumenExposicionYActuar(t *testing.T) {
	ahora := time.Now()
	store := &fakePanelStore{
		scans: []ingest.ScanSummary{{
			Host: "ci-web-01", ScannedAt: ahora, ContractVersion: 3,
			LastSeen: ahora,
		}},
		hallazgosPorHost: map[string][]ingest.Finding{
			"ci-web-01": {
				{Key: "c1", Kind: "cve", CVEID: "CVE-1", Service: "apache2",
					Version: "1", Severity: "CRÍTICA", Priority: "actuar", Evidence: "e"},
				{Key: "e1", Kind: "telnet", Service: "tcp/23",
					Severity: "media", Priority: "revisar", Evidence: "e"},
				{Key: "e2", Kind: "all-interfaces", Service: "nginx",
					Severity: "ALTA", Priority: "actuar", Evidence: "e"},
			},
		},
	}
	rec := httptest.NewRecorder()
	nuevoPanelTest(store, &fakePanelSyncer{}).Maquinas(rec,
		httptest.NewRequest(http.MethodGet, "/maquinas", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d: %s", rec.Code, rec.Body.String())
	}
	cuerpo := rec.Body.String()
	if !strings.Contains(cuerpo, "3 hallazgos · 1 crítica · 1 alta · 2 exposición · 2 en actuar") {
		t.Fatalf("falta resumen enriquecido: %s", cuerpo)
	}
}

func TestPanelMaquinasUltimoContactoYSinReportar(t *testing.T) {
	ahora := time.Now()
	store := &fakePanelStore{
		scans: []ingest.ScanSummary{
			{
				Host: "ci-caida", ScannedAt: ahora.Add(-72 * time.Hour),
				ReceivedAt:      ahora.Add(-72 * time.Hour),
				LastSeen:        ahora.Add(-50 * time.Hour),
				ContractVersion: 3,
			},
			{
				Host: "ci-viva", ScannedAt: ahora.Add(-72 * time.Hour),
				ReceivedAt:      ahora.Add(-72 * time.Hour),
				LastSeen:        ahora.Add(-time.Hour),
				ContractVersion: 3,
			},
		},
		hallazgosPorHost: map[string][]ingest.Finding{
			"ci-caida": {}, "ci-viva": {},
		},
	}
	rec := httptest.NewRecorder()
	nuevoPanelTest(store, &fakePanelSyncer{}).Maquinas(rec,
		httptest.NewRequest(http.MethodGet, "/maquinas", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d: %s", rec.Code, rec.Body.String())
	}
	cuerpo := rec.Body.String()
	if !strings.Contains(cuerpo, "Sin reportar hace 2 días") {
		t.Fatalf("falta marca de host sin reportar: %s", cuerpo)
	}
	if !strings.Contains(cuerpo, "Reportó hace 1 h") {
		t.Fatalf("falta contacto reciente: %s", cuerpo)
	}
	if !strings.Contains(cuerpo, "ci-caida") || !strings.Contains(cuerpo, "hace 3 días") {
		t.Fatalf("el host sin reportar debe seguir visible con su último escaneo: %s", cuerpo)
	}
	if strings.Count(cuerpo, "Sin reportar") != 1 {
		t.Fatalf("solo ci-caida debe marcarse sin reportar: %s", cuerpo)
	}

	panel := NewPanelHandler(store, &fakePanelSyncer{}, time.UTC, nil, 72*time.Hour)
	rec = httptest.NewRecorder()
	panel.Maquinas(rec, httptest.NewRequest(http.MethodGet, "/maquinas", nil))
	if strings.Contains(rec.Body.String(), "Sin reportar") {
		t.Fatalf("con umbral 72h no debía marcar sin reportar: %s", rec.Body.String())
	}
}
