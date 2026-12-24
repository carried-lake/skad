package handlers

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/fabian/skad/internal/ingest"
	"github.com/fabian/skad/internal/watchlist"
)

func itemScan() watchlist.Item {
	return watchlist.Item{
		ID: "uuid-scan", Label: "ci-web-01/nginx", Vendor: "nginx",
		Product: "nginx", Mode: watchlist.ModoExact, Origin: "scan", Host: "ci-web-01",
	}
}

func TestPanelMuestraHostYOrigen(t *testing.T) {
	store := &fakePanelStore{
		items:   []watchlist.Item{itemDemo(), itemScan()},
		matches: watchlist.MatchResult{Total: 0},
		counts:  map[string]int{"uuid-1": 1, "uuid-scan": 2},
	}
	rec := httptest.NewRecorder()
	nuevoPanelTest(store, &fakePanelSyncer{}).Home(rec, httptest.NewRequest(http.MethodGet, "/", nil))

	cuerpo := rec.Body.String()
	for _, texto := range []string{"manual", "scan", "ci-web-01", "ci-web-01/nginx"} {
		if !strings.Contains(cuerpo, texto) {
			t.Fatalf("falta %q en el HTML: %s", texto, cuerpo)
		}
	}
}

func TestPanelSinBajaScan(t *testing.T) {
	store := &fakePanelStore{
		items:   []watchlist.Item{itemDemo(), itemScan()},
		matches: watchlist.MatchResult{Total: 0},
		counts:  map[string]int{"uuid-1": 1, "uuid-scan": 2},
	}
	rec := httptest.NewRecorder()
	nuevoPanelTest(store, &fakePanelSyncer{}).Home(rec, httptest.NewRequest(http.MethodGet, "/", nil))

	cuerpo := rec.Body.String()
	if !strings.Contains(cuerpo, `href="/watchlist/uuid-1/delete`) {
		t.Fatalf("la entrada manual conserva su baja: %s", cuerpo)
	}
	if strings.Contains(cuerpo, "uuid-scan/delete") {
		t.Fatalf("la entrada de escaneo no debe ofrecer baja: %s", cuerpo)
	}
	if strings.Count(cuerpo, `class="watchlist-remove"`) != 1 {
		t.Fatalf("el enlace de baja aparece %d veces, quiero solo la manual",
			strings.Count(cuerpo, `class="watchlist-remove"`))
	}
}

func TestPanelEscaneosEnlazaHost(t *testing.T) {
	escaneado := time.Now().Add(-2 * time.Hour)
	store := &fakePanelStore{
		matches: watchlist.MatchResult{Total: 0},
		scans: []ingest.ScanSummary{{
			Host: "ci-web-01", ScannedAt: escaneado, ReceivedAt: escaneado,
			ContractVersion: 2, Services: 10, Mapped: 7, Unmapped: 3,
		}},
		sources: map[string][]ingest.Source{
			"ci-web-01": {{Name: "osv", UpdatedAt: escaneado.Add(-time.Hour)}},
		},
	}
	rec := httptest.NewRecorder()
	nuevoPanelTest(store, &fakePanelSyncer{}).Home(rec,
		httptest.NewRequest(http.MethodGet, "/", nil))
	cuerpo := rec.Body.String()
	for _, texto := range []string{
		`href="/maquinas/ci-web-01"`, "ci-web-01", "hace 2 h",
		"7 mapeados", "3 sin mapear", "osv",
	} {
		if !strings.Contains(cuerpo, texto) {
			t.Fatalf("falta %q en el bloque de escaneos: %s", texto, cuerpo)
		}
	}

	rec = httptest.NewRecorder()
	nuevoPanelTest(&fakePanelStore{matches: watchlist.MatchResult{Total: 0}}, &fakePanelSyncer{}).
		Home(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	cuerpo = rec.Body.String()
	if !strings.Contains(cuerpo, "Sin escaneos") || strings.Contains(cuerpo, `href="/maquinas/`) {
		t.Fatalf("estado sin escaneos incorrecto: %s", cuerpo)
	}
}

func TestPanelFrescuraPorHost(t *testing.T) {
	escaneado := time.Now().Add(-2 * time.Hour)
	store := &fakePanelStore{
		matches: watchlist.MatchResult{Total: 0},
		scans: []ingest.ScanSummary{{
			Host: "ci-web-01", ScannedAt: escaneado, ReceivedAt: escaneado,
			ContractVersion: 1, Services: 10, Mapped: 7, Unmapped: 3,
		}},
		sources: map[string][]ingest.Source{
			"ci-web-01": {
				{Name: "osv", UpdatedAt: escaneado.Add(-time.Hour)},
				{Name: "kev", UpdatedAt: escaneado.Add(-2 * time.Hour)},
			},
		},
	}
	rec := httptest.NewRecorder()
	nuevoPanelTest(store, &fakePanelSyncer{}).Home(rec, httptest.NewRequest(http.MethodGet, "/", nil))

	cuerpo := rec.Body.String()
	for _, texto := range []string{"Escaneos", "ci-web-01", "hace 2 h", "7 mapeados",
		"3 sin mapear", "osv", "kev"} {
		if !strings.Contains(cuerpo, texto) {
			t.Fatalf("falta %q en la frescura: %s", texto, cuerpo)
		}
	}

	rec = httptest.NewRecorder()
	nuevoPanelTest(&fakePanelStore{matches: watchlist.MatchResult{Total: 0}}, &fakePanelSyncer{}).
		Home(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	if !strings.Contains(rec.Body.String(), "Sin escaneos") {
		t.Fatalf("falta el estado sin escaneos: %s", rec.Body.String())
	}
}

func TestPanelEscaneosUltimoContacto(t *testing.T) {
	ahora := time.Now()
	store := &fakePanelStore{
		matches: watchlist.MatchResult{Total: 0},
		scans: []ingest.ScanSummary{{
			Host: "ci-caida", ScannedAt: ahora.Add(-30 * time.Hour),
			ReceivedAt:      ahora.Add(-30 * time.Hour),
			LastSeen:        ahora.Add(-30 * time.Hour),
			ContractVersion: 3,
		}},
		sources: map[string][]ingest.Source{},
	}
	rec := httptest.NewRecorder()
	nuevoPanelTest(store, &fakePanelSyncer{}).Home(rec,
		httptest.NewRequest(http.MethodGet, "/", nil))
	cuerpo := rec.Body.String()
	if !strings.Contains(cuerpo, "Sin reportar hace 1 días") {
		t.Fatalf("falta marca de sin reportar en Escaneos: %s", cuerpo)
	}

	store.scans[0].LastSeen = ahora.Add(-5 * time.Minute)
	rec = httptest.NewRecorder()
	nuevoPanelTest(store, &fakePanelSyncer{}).Home(rec,
		httptest.NewRequest(http.MethodGet, "/", nil))
	cuerpo = rec.Body.String()
	if !strings.Contains(cuerpo, "Reportó hace 5 min") || strings.Contains(cuerpo, "Sin reportar") {
		t.Fatalf("contacto reciente mal mostrado: %s", cuerpo)
	}
}
