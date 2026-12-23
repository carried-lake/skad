package handlers

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/fabian/skad/internal/ingest"
	"github.com/fabian/skad/internal/watchlist"
)

func requestMaquina(panel *PanelHandler, host string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodGet, "/maquinas/"+url.PathEscape(host), nil)
	req.SetPathValue("host", host)
	rec := httptest.NewRecorder()
	panel.Maquina(rec, req)
	return rec
}

func TestPanelMaquinaV3MuestraHallazgos(t *testing.T) {
	detalle := ingest.ScanDetail{
		ScanSummary: ingest.ScanSummary{
			Host: "ci-web-01", ScannedAt: time.Now(), ContractVersion: 3,
			OSName: "Ubuntu", OSVersion: "24.04",
		},
		Services: []ingest.Service{{Name: "apache2", Kind: "systemd", Version: "2.4.62-1"}},
	}
	store := &fakePanelStore{
		maquinaDetalles: map[string]ingest.ScanDetail{"ci-web-01": detalle},
		hallazgosPorHost: map[string][]ingest.Finding{
			"ci-web-01": {{
				Key: "cve:CVE-2026-0001:apache2", CVEID: "CVE-2026-0001",
				Service: "apache2", Version: "2.4.62-1~deb13u1",
				FixedVersion: "2.4.66-1~deb13u1", Severity: "ALTA",
				Evidence: "escucha en 0.0.0.0:80", Source: "osv",
			}},
		},
		matches: watchlist.MatchResult{Items: []watchlist.CVEMatch{matchDemo()}, Total: 99},
	}
	rec := requestMaquina(nuevoPanelTest(store, &fakePanelSyncer{}), "ci-web-01")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d: %s", rec.Code, rec.Body.String())
	}
	cuerpo := rec.Body.String()
	for _, texto := range []string{
		"Hallazgos de la máquina", "CVE-2026-0001", "apache2", "2.4.62-1~deb13u1",
		"2.4.66-1~deb13u1", "Alta", "sev-high", "escucha en 0.0.0.0:80",
		"reportados por el agente", "<caption", `scope="col">Servicio`,
	} {
		if !strings.Contains(cuerpo, texto) {
			t.Fatalf("falta %q en el detalle v3: %s", texto, cuerpo)
		}
	}
	if strings.Contains(cuerpo, "El cruce de CVEs es por producto/CPE") {
		t.Fatalf("la nota v2 no debe aparecer en v3: %s", cuerpo)
	}
	if store.matchesHits != 0 {
		t.Fatalf("MatchesPanel se llamó %d veces para v3", store.matchesHits)
	}
	if store.hallazgosHits != 1 {
		t.Fatalf("HallazgosHost hits = %d", store.hallazgosHits)
	}
}

func TestPanelMaquinaV3SinHallazgosNoCaeAProducto(t *testing.T) {
	store := &fakePanelStore{
		maquinaDetalles: map[string]ingest.ScanDetail{
			"ci-web-01": {
				ScanSummary: ingest.ScanSummary{
					Host: "ci-web-01", ScannedAt: time.Now(), ContractVersion: 3,
				},
				Services: []ingest.Service{{Name: "apache2", Kind: "systemd"}},
			},
		},
		matches: watchlist.MatchResult{Items: []watchlist.CVEMatch{matchDemo()}, Total: 1},
	}
	rec := requestMaquina(nuevoPanelTest(store, &fakePanelSyncer{}), "ci-web-01")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d: %s", rec.Code, rec.Body.String())
	}
	cuerpo := rec.Body.String()
	if !strings.Contains(cuerpo, "Sin hallazgos reportados") {
		t.Fatalf("falta estado vacío de hallazgos: %s", cuerpo)
	}
	if strings.Contains(cuerpo, "CVE-2026-0001") {
		t.Fatalf("un v3 sin hallazgos no debe caer al matching por producto: %s", cuerpo)
	}
	if store.matchesHits != 0 {
		t.Fatalf("MatchesPanel se llamó %d veces para v3 vacío", store.matchesHits)
	}
}

func TestPanelMaquinaV3NoConsultaMatches(t *testing.T) {
	store := &fakePanelStore{
		maquinaDetalles: map[string]ingest.ScanDetail{
			"ci-web-01": {
				ScanSummary: ingest.ScanSummary{
					Host: "ci-web-01", ScannedAt: time.Now(), ContractVersion: 3,
				},
			},
		},
		hallazgosPorHost: map[string][]ingest.Finding{
			"ci-web-01": {{Key: "k", CVEID: "CVE-9", Service: "nginx",
				Version: "1.0", Severity: "MEDIA", Evidence: "e"}},
		},
		matchesPorHost: map[string]watchlist.MatchResult{
			"ci-web-01": {Items: []watchlist.CVEMatch{matchDemo()}, Total: 7},
		},
	}
	rec := requestMaquina(nuevoPanelTest(store, &fakePanelSyncer{}), "ci-web-01")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d: %s", rec.Code, rec.Body.String())
	}
	cuerpo := rec.Body.String()
	if strings.Contains(cuerpo, "CVE-2026-0001") || store.matchesHits != 0 ||
		len(store.hostFilters) != 0 {
		t.Fatalf("v3 no debe consultar matches: %s", cuerpo)
	}
}

func TestPanelMaquinaV3FixedVersionVacia(t *testing.T) {
	store := &fakePanelStore{
		maquinaDetalles: map[string]ingest.ScanDetail{
			"ci-web-01": {
				ScanSummary: ingest.ScanSummary{
					Host: "ci-web-01", ScannedAt: time.Now(), ContractVersion: 3,
				},
			},
		},
		hallazgosPorHost: map[string][]ingest.Finding{
			"ci-web-01": {{Key: "k", CVEID: "CVE-9", Service: "nginx",
				Version: "1.0", Severity: "MEDIA", Evidence: "e"}},
		},
	}
	rec := requestMaquina(nuevoPanelTest(store, &fakePanelSyncer{}), "ci-web-01")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d: %s", rec.Code, rec.Body.String())
	}
	cuerpo := rec.Body.String()
	if !strings.Contains(cuerpo, `>—</td>`) {
		t.Fatalf("fixed_version vacío debe mostrar —: %s", cuerpo)
	}
}

func TestPanelMaquinaV2MantieneMatches(t *testing.T) {
	store := &fakePanelStore{
		maquinaDetalles: map[string]ingest.ScanDetail{
			"ci-srv-v2": {
				ScanSummary: ingest.ScanSummary{
					Host: "ci-srv-v2", ScannedAt: time.Now(), ContractVersion: 2,
				},
				Services: []ingest.Service{{Name: "apache2", Kind: "systemd"}},
			},
		},
		matches: watchlist.MatchResult{Items: []watchlist.CVEMatch{matchDemo()}, Total: 1},
	}
	rec := requestMaquina(nuevoPanelTest(store, &fakePanelSyncer{}), "ci-srv-v2")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d: %s", rec.Code, rec.Body.String())
	}
	cuerpo := rec.Body.String()
	for _, texto := range []string{
		"CVEs de la máquina", "CVE-2026-0001", "El cruce de CVEs es por producto/CPE",
	} {
		if !strings.Contains(cuerpo, texto) {
			t.Fatalf("falta %q en el detalle v2: %s", texto, cuerpo)
		}
	}
	if store.hallazgosHits != 0 || store.matchesHits != 1 {
		t.Fatalf("v2 usó hallazgos=%d matches=%d", store.hallazgosHits, store.matchesHits)
	}
}

func TestPanelMaquinaDetalleSO(t *testing.T) {
	detalle := ingest.ScanDetail{
		ScanSummary: ingest.ScanSummary{
			Host: "ci-web-01", ScannedAt: time.Now().Add(-2 * time.Hour),
			Distro: "debian", OSName: "Ubuntu", OSVersion: "24.04",
			PackageBackend: "dpkg",
		},
		Services: []ingest.Service{{Name: "apache2", Kind: "systemd"}},
	}
	store := &fakePanelStore{maquinaDetalles: map[string]ingest.ScanDetail{"ci-web-01": detalle}}
	rec := requestMaquina(nuevoPanelTest(store, &fakePanelSyncer{}), "CI-WEB-01")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d: %s", rec.Code, rec.Body.String())
	}
	cuerpo := rec.Body.String()
	for _, texto := range []string{
		"ci-web-01", "Ubuntu 24.04", "debian/dpkg", "← Volver a máquinas",
		`href="/maquinas" aria-current="page">Máquinas</a>`,
	} {
		if !strings.Contains(cuerpo, texto) {
			t.Fatalf("falta %q en el detalle: %s", texto, cuerpo)
		}
	}
	if store.maquinaHost != "ci-web-01" || store.maquinaHits != 1 {
		t.Fatalf("host consultado = %q (%d hits)", store.maquinaHost, store.maquinaHits)
	}
}

func TestPanelMaquinaSOAusente(t *testing.T) {
	store := &fakePanelStore{maquinaDetalles: map[string]ingest.ScanDetail{
		"ci-web-01": {
			ScanSummary: ingest.ScanSummary{Host: "ci-web-01", ScannedAt: time.Now()},
			Services:    []ingest.Service{{Name: "cron", Kind: "systemd"}},
		},
	}}
	rec := requestMaquina(nuevoPanelTest(store, &fakePanelSyncer{}), "ci-web-01")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d: %s", rec.Code, rec.Body.String())
	}
	cuerpo := rec.Body.String()
	for _, texto := range []string{"SO no informado", "cron"} {
		if !strings.Contains(cuerpo, texto) {
			t.Fatalf("falta %q en el detalle sin SO: %s", texto, cuerpo)
		}
	}
}

func TestPanelMaquinaTecnologias(t *testing.T) {
	store := &fakePanelStore{maquinaDetalles: map[string]ingest.ScanDetail{
		"ci-web-01": {
			ScanSummary: ingest.ScanSummary{
				Host: "ci-web-01", ScannedAt: time.Now(), OSName: "Ubuntu", OSVersion: "24.04",
			},
			Services: []ingest.Service{
				{Name: "apache2", Kind: "systemd", Version: "2.4.66",
					Product: "apache", CPE: &ingest.CPE{Vendor: "apache", Product: "http_server"}},
				{Name: "cron", Kind: "systemd"},
			},
		},
	}}
	rec := requestMaquina(nuevoPanelTest(store, &fakePanelSyncer{}), "ci-web-01")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d: %s", rec.Code, rec.Body.String())
	}
	cuerpo := rec.Body.String()
	for _, texto := range []string{
		"Tecnologías", `scope="col">Servicio`, `scope="row">apache2`,
		"2.4.66", "apache/http_server", "cron", "Sin mapear", "—",
		"no compara la versión instalada",
	} {
		if !strings.Contains(cuerpo, texto) {
			t.Fatalf("falta %q en las tecnologías: %s", texto, cuerpo)
		}
	}

	store.maquinaDetalles["ci-web-01"] = ingest.ScanDetail{
		ScanSummary: ingest.ScanSummary{Host: "ci-web-01", ScannedAt: time.Now()},
		Services:    nil,
	}
	rec = requestMaquina(nuevoPanelTest(store, &fakePanelSyncer{}), "ci-web-01")
	if !strings.Contains(rec.Body.String(), "Sin tecnologías informadas") {
		t.Fatalf("falta estado vacío de tecnologías: %s", rec.Body.String())
	}
}

func TestPanelMaquinaFrescuraYFuentes(t *testing.T) {
	escaneado := time.Now().Add(-2 * time.Hour)
	store := &fakePanelStore{
		maquinaDetalles: map[string]ingest.ScanDetail{
			"ci-web-01": {
				ScanSummary: ingest.ScanSummary{
					Host: "ci-web-01", ScannedAt: escaneado, Mapped: 7, Unmapped: 3,
				},
				Services: []ingest.Service{{Name: "apache2", Kind: "systemd"}},
			},
			"ci-sin-fuentes": {
				ScanSummary: ingest.ScanSummary{Host: "ci-sin-fuentes", ScannedAt: escaneado},
			},
		},
		sources: map[string][]ingest.Source{
			"ci-web-01": {
				{Name: "osv", UpdatedAt: escaneado.Add(-time.Hour)},
				{Name: "kev", UpdatedAt: escaneado.Add(-2 * time.Hour)},
			},
		},
	}
	rec := requestMaquina(nuevoPanelTest(store, &fakePanelSyncer{}), "ci-web-01")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d: %s", rec.Code, rec.Body.String())
	}
	cuerpo := rec.Body.String()
	for _, texto := range []string{"hace 2 h", "7 mapeados", "3 sin mapear", "osv", "kev"} {
		if !strings.Contains(cuerpo, texto) {
			t.Fatalf("falta %q en la frescura: %s", texto, cuerpo)
		}
	}

	rec = requestMaquina(nuevoPanelTest(store, &fakePanelSyncer{}), "ci-sin-fuentes")
	cuerpo = rec.Body.String()
	if !strings.Contains(cuerpo, "Sin fuentes informadas") {
		t.Fatalf("falta estado sin fuentes: %s", cuerpo)
	}
}

func TestPanelMaquinaInexistente(t *testing.T) {
	store := &fakePanelStore{maquinaErrores: map[string]error{
		"no-existe": ingest.ErrHostNoEncontrado,
	}}
	rec := requestMaquina(nuevoPanelTest(store, &fakePanelSyncer{}), "no-existe")
	if rec.Code != http.StatusNotFound {
		t.Fatalf("status = %d, esperado 404: %s", rec.Code, rec.Body.String())
	}
	cuerpo := rec.Body.String()
	for _, texto := range []string{"Máquina no encontrada", `href="/maquinas"`} {
		if !strings.Contains(cuerpo, texto) {
			t.Fatalf("falta %q en el 404: %s", texto, cuerpo)
		}
	}
	if store.maquinaHits != 1 {
		t.Fatalf("hits = %d, esperado 1", store.maquinaHits)
	}
}

func TestPanelMaquinaHostInvalido(t *testing.T) {
	for _, host := range []string{"ci/web", "", "ci web", strings.Repeat("a", 254)} {
		store := &fakePanelStore{}
		rec := requestMaquina(nuevoPanelTest(store, &fakePanelSyncer{}), host)
		if rec.Code != http.StatusNotFound {
			t.Fatalf("host %q: status = %d, esperado 404", host, rec.Code)
		}
		if !strings.Contains(rec.Body.String(), `href="/maquinas"`) {
			t.Fatalf("host %q: falta enlace a /maquinas", host)
		}
		if store.maquinaHits != 0 {
			t.Fatalf("host %q: no debía consultar el store (%d hits)", host, store.maquinaHits)
		}
	}
}

func TestPanelMaquinaCVEsYReturnTo(t *testing.T) {
	store := &fakePanelStore{
		maquinaDetalles: map[string]ingest.ScanDetail{
			"ci-web-01": {
				ScanSummary: ingest.ScanSummary{Host: "ci-web-01", ScannedAt: time.Now()},
				Services:    []ingest.Service{{Name: "apache2", Kind: "systemd"}},
			},
		},
		matches: watchlist.MatchResult{
			Items: []watchlist.CVEMatch{matchDemo()}, Total: 1, Criticas: 1,
		},
	}
	rec := requestMaquina(nuevoPanelTest(store, &fakePanelSyncer{}), "ci-web-01")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d: %s", rec.Code, rec.Body.String())
	}
	cuerpo := rec.Body.String()
	for _, texto := range []string{
		"CVE-2026-0001", "Crítica",
		`href="/cves/CVE-2026-0001?return_to=%2Fmaquinas%2Fci-web-01"`,
		"Mostrando 1 de 1",
	} {
		if !strings.Contains(cuerpo, texto) {
			t.Fatalf("falta %q en las CVEs: %s", texto, cuerpo)
		}
	}
	if store.lastFilter.Host != "ci-web-01" || store.lastFilter.Limite != watchlist.LimitePanel {
		t.Fatalf("filtro de CVEs = %+v", store.lastFilter)
	}
}

func TestPanelMaquinaPaginacion(t *testing.T) {
	primera := make([]watchlist.CVEMatch, watchlist.LimitePanel)
	for i := range primera {
		fecha := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC).Add(time.Duration(i) * time.Hour)
		primera[i] = watchlist.CVEMatch{
			CVEID:     "cve-2026-" + strings.Repeat("0", 2) + pad2(i+1),
			Severidad: "CRITICAL", Fecha: &fecha, Labels: []string{"ci-web-01/apache"},
		}
	}
	store := &fakePanelStore{
		maquinaDetalles: map[string]ingest.ScanDetail{
			"ci-web-01": {
				ScanSummary: ingest.ScanSummary{Host: "ci-web-01", ScannedAt: time.Now()},
			},
		},
		matches: watchlist.MatchResult{Items: primera, Total: 30, Criticas: 30},
	}
	panel := nuevoPanelTest(store, &fakePanelSyncer{})
	rec := requestMaquina(panel, "ci-web-01")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d: %s", rec.Code, rec.Body.String())
	}
	cuerpo := rec.Body.String()
	if !strings.Contains(cuerpo, "Mostrando 25 de 30") || !strings.Contains(cuerpo, "Siguiente") {
		t.Fatalf("falta contador o Siguiente: %s", cuerpo)
	}
	if n := strings.Count(cuerpo, `class="cve-link"`); n != 25 {
		t.Fatalf("filas página 1 = %d, quiero 25", n)
	}
	if strings.Contains(cuerpo, ">Anterior</a>") {
		t.Fatal("la primera página no debe tener Anterior")
	}
	re := regexp.MustCompile(`href="/maquinas/ci-web-01\?cursor=([^"]+)"`)
	m := re.FindStringSubmatch(cuerpo)
	if len(m) != 2 {
		t.Fatalf("no se encontró Siguiente con cursor: %s", cuerpo)
	}
	cursor, err := url.QueryUnescape(strings.ReplaceAll(m[1], "&amp;", "&"))
	if err != nil {
		t.Fatalf("cursor URL: %v", err)
	}
	decodificado, err := watchlist.DecodificarCursorPanel(cursor)
	if err != nil {
		t.Fatalf("cursor inválido: %v", err)
	}
	if _, err := store.MatchesPanel(t.Context(), watchlist.PanelFilter{Host: "ci-web-01", Cursor: decodificado}); err != nil {
		t.Fatalf("cursor del handler no sirve para el store: %v", err)
	}

	segunda := make([]watchlist.CVEMatch, 5)
	for i := range segunda {
		fecha := time.Date(2026, 1, 2, 0, 0, 0, 0, time.UTC).Add(time.Duration(i) * time.Hour)
		segunda[i] = watchlist.CVEMatch{
			CVEID:     "cve-2026-" + strings.Repeat("0", 2) + pad2(26+i),
			Severidad: "HIGH", Fecha: &fecha, Labels: []string{"ci-web-01/apache"},
		}
	}
	store.matches = watchlist.MatchResult{Items: segunda, Total: 30, Altas: 30}
	req := httptest.NewRequest(http.MethodGet,
		"/maquinas/ci-web-01?cursor="+url.QueryEscape(cursor), nil)
	req.SetPathValue("host", "ci-web-01")
	rec = httptest.NewRecorder()
	panel.Maquina(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("página 2 status = %d: %s", rec.Code, rec.Body.String())
	}
	cuerpo = rec.Body.String()
	if !strings.Contains(cuerpo, "Mostrando 26 a 30 de 30") || !strings.Contains(cuerpo, "Anterior") {
		t.Fatalf("falta rango o Anterior en página 2: %s", cuerpo)
	}
	for i := 1; i <= 30; i++ {
		id := "CVE-2026-00" + pad2(i)
		if i <= 25 && i <= 30 {
			if strings.Contains(cuerpo, id) {
				t.Fatalf("la página 2 repite %s", id)
			}
		}
	}
	if n := strings.Count(cuerpo, `class="cve-link"`); n != 5 {
		t.Fatalf("filas página 2 = %d, quiero 5", n)
	}
}

func pad2(n int) string {
	if n < 10 {
		return "0" + string(rune('0'+n))
	}
	decenas := n / 10
	unidades := n % 10
	return string(rune('0'+decenas)) + string(rune('0'+unidades))
}

func TestPanelMaquinaSinCVEs(t *testing.T) {
	store := &fakePanelStore{
		maquinaDetalles: map[string]ingest.ScanDetail{
			"ci-web-01": {
				ScanSummary: ingest.ScanSummary{Host: "ci-web-01", ScannedAt: time.Now()},
				Services:    []ingest.Service{{Name: "cron", Kind: "systemd"}},
			},
		},
		matches: watchlist.MatchResult{Total: 0},
	}
	rec := requestMaquina(nuevoPanelTest(store, &fakePanelSyncer{}), "ci-web-01")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d: %s", rec.Code, rec.Body.String())
	}
	cuerpo := rec.Body.String()
	for _, texto := range []string{
		"No hay CVEs que coincidan con esta máquina", "Tecnologías", "cron", "SO no informado",
	} {
		if !strings.Contains(cuerpo, texto) {
			t.Fatalf("falta %q en el estado sin CVEs: %s", texto, cuerpo)
		}
	}
}

func TestPanelMaquinaV3IgnoraCursorInvalido(t *testing.T) {
	store := &fakePanelStore{
		maquinaDetalles: map[string]ingest.ScanDetail{
			"ci-web-01": {
				ScanSummary: ingest.ScanSummary{
					Host: "ci-web-01", ScannedAt: time.Now(), ContractVersion: 3,
				},
			},
		},
		hallazgosPorHost: map[string][]ingest.Finding{
			"ci-web-01": {{Key: "k", CVEID: "CVE-9", Service: "nginx",
				Version: "1.0", Severity: "MEDIA", Evidence: "e"}},
		},
	}
	rec := requestMaquinaConQuery(nuevoPanelTest(store, &fakePanelSyncer{}),
		"ci-web-01", "cursor=no-es-base64")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, esperado 200: %s", rec.Code, rec.Body.String())
	}
	cuerpo := rec.Body.String()
	if !strings.Contains(cuerpo, "CVE-9") || !strings.Contains(cuerpo, "Hallazgos de la máquina") {
		t.Fatalf("el detalle v3 debe mostrarse ignorando el cursor legado: %s", cuerpo)
	}
	if store.matchesHits != 0 {
		t.Fatalf("MatchesPanel se llamó %d veces para v3", store.matchesHits)
	}
}

func TestPanelMaquinaCursorInvalido(t *testing.T) {
	store := &fakePanelStore{
		maquinaDetalles: map[string]ingest.ScanDetail{
			"ci-web-01": {ScanSummary: ingest.ScanSummary{Host: "ci-web-01", ScannedAt: time.Now()}},
		},
	}
	rec := requestMaquinaConQuery(nuevoPanelTest(store, &fakePanelSyncer{}), "ci-web-01", "cursor=no-es-base64")
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, esperado 400: %s", rec.Code, rec.Body.String())
	}
	cuerpo := rec.Body.String()
	if !strings.Contains(cuerpo, "Cursor inválido") || !strings.Contains(cuerpo, `role="alert"`) {
		t.Fatalf("body = %s", cuerpo)
	}
	if store.maquinaHits != 1 || store.matchesHits != 0 {
		t.Fatalf("cursor inválido: detalle=%d matches=%d, esperado 1/0",
			store.maquinaHits, store.matchesHits)
	}
}

func requestMaquinaConQuery(panel *PanelHandler, host, query string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodGet, "/maquinas/"+url.PathEscape(host)+"?"+query, nil)
	req.SetPathValue("host", host)
	rec := httptest.NewRecorder()
	panel.Maquina(rec, req)
	return rec
}

func TestPanelMaquinaErrorStore(t *testing.T) {
	store := &fakePanelStore{maquinaDetalleErr: errors.New("base caída")}
	rec := requestMaquina(nuevoPanelTest(store, &fakePanelSyncer{}), "ci-web-01")
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("status = %d, esperado 500: %s", rec.Code, rec.Body.String())
	}
	cuerpo := rec.Body.String()
	for _, texto := range []string{`role="alert"`, "base caída", "<details"} {
		if !strings.Contains(cuerpo, texto) {
			t.Fatalf("falta %q en el error: %s", texto, cuerpo)
		}
	}

	store = &fakePanelStore{
		maquinaDetalles: map[string]ingest.ScanDetail{
			"ci-web-01": {ScanSummary: ingest.ScanSummary{Host: "ci-web-01", ScannedAt: time.Now()}},
		},
		sourcesErr: errors.New("fuentes caídas"),
	}
	rec = requestMaquina(nuevoPanelTest(store, &fakePanelSyncer{}), "ci-web-01")
	if rec.Code != http.StatusInternalServerError || !strings.Contains(rec.Body.String(), "fuentes caídas") {
		t.Fatalf("error de fuentes: status = %d, body = %s", rec.Code, rec.Body.String())
	}
}
