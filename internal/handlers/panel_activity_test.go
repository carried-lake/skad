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

func TestActividadRecienteBloqueYOrden(t *testing.T) {
	ahora := time.Now()
	store := &fakePanelStore{
		matches: watchlist.MatchResult{},
		actividad: []ingest.Actividad{
			{
				Tipo: ingest.ActividadScan, Host: "ci-web-01",
				Fecha: ahora.Add(-2 * time.Hour), Servicios: 10, Mapeados: 7,
			},
			{
				Tipo: ingest.ActividadTriaje, Host: "ci-db-01",
				Fecha: ahora.Add(-5 * time.Minute), Clave: "cve:CVE-2026-0001:apache2",
				EstadoAnterior: "nuevo", EstadoNuevo: "mitigado", Nota: "parche pendiente",
			},
		},
	}
	rec := httptest.NewRecorder()
	nuevoPanelTest(store, &fakePanelSyncer{}).Home(rec, httptest.NewRequest(http.MethodGet, "/", nil))

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d: %s", rec.Code, rec.Body.String())
	}
	if store.actividadLimite != 10 {
		t.Fatalf("límite pedido = %d, quiero 10", store.actividadLimite)
	}
	cuerpo := rec.Body.String()
	for _, texto := range []string{
		"Actividad reciente", "ci-web-01", `href="/maquinas/ci-web-01"`,
		"10 servicios · 7 mapeados", "hace 2 h",
		"ci-db-01", "cve:CVE-2026-0001:apache2", "nuevo → mitigado",
		"parche pendiente", "hace 5 min",
	} {
		if !strings.Contains(cuerpo, texto) {
			t.Fatalf("falta %q en el HTML: %s", texto, cuerpo)
		}
	}
	if strings.Index(cuerpo, "hace 5 min") > strings.Index(cuerpo, "hace 2 h") {
		t.Fatal("la actividad más reciente debe aparecer primero")
	}
}

func TestActividadRecienteAltaSinAnterior(t *testing.T) {
	store := &fakePanelStore{
		matches: watchlist.MatchResult{},
		actividad: []ingest.Actividad{{
			Tipo: ingest.ActividadTriaje, Host: "ci-web-01",
			Fecha: time.Now(), Clave: "k1", EstadoAnterior: "", EstadoNuevo: "en_revision",
		}},
	}
	rec := httptest.NewRecorder()
	nuevoPanelTest(store, &fakePanelSyncer{}).Home(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	cuerpo := rec.Body.String()
	if !strings.Contains(cuerpo, "— → en_revision") {
		t.Fatalf("alta sin estado anterior no visible: %s", cuerpo)
	}
}

func TestActividadRecienteVacia(t *testing.T) {
	store := &fakePanelStore{matches: watchlist.MatchResult{}}
	rec := httptest.NewRecorder()
	nuevoPanelTest(store, &fakePanelSyncer{}).Home(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	cuerpo := rec.Body.String()
	if !strings.Contains(cuerpo, "Actividad reciente") ||
		!strings.Contains(cuerpo, "Sin actividad reciente") {
		t.Fatalf("estado vacío de actividad ausente: %s", cuerpo)
	}
}

func TestActividadRecienteTopeDiez(t *testing.T) {
	actividad := make([]ingest.Actividad, 0, 12)
	for i := 0; i < 12; i++ {
		actividad = append(actividad, ingest.Actividad{
			Tipo: ingest.ActividadScan, Host: "host-" + string(rune('a'+i)),
			Fecha: time.Now().Add(-time.Duration(i) * time.Minute),
		})
	}
	store := &fakePanelStore{matches: watchlist.MatchResult{}, actividad: actividad}
	rec := httptest.NewRecorder()
	nuevoPanelTest(store, &fakePanelSyncer{}).Home(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	cuerpo := rec.Body.String()
	if strings.Count(cuerpo, `class="actividad-item`) != 10 {
		t.Fatalf("entradas de actividad = %d, quiero 10",
			strings.Count(cuerpo, `class="actividad-item`))
	}
	if strings.Contains(cuerpo, `href="/maquinas/host-k"`) || strings.Contains(cuerpo, `href="/maquinas/host-l"`) {
		t.Fatal("el bloque mostró entradas fuera del tope")
	}
}

func TestActividadRecienteErrorBase(t *testing.T) {
	store := &fakePanelStore{
		matches:      watchlist.MatchResult{},
		actividadErr: errors.New("base caída"),
	}
	rec := httptest.NewRecorder()
	nuevoPanelTest(store, &fakePanelSyncer{}).Home(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("status = %d, quiero 500", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "No se pudo leer la base de datos") {
		t.Fatalf("falta mensaje de error: %s", rec.Body.String())
	}
}
