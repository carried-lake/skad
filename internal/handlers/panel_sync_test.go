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

	"github.com/fabian/skad/internal/cvesync"
	"github.com/fabian/skad/internal/watchlist"
)

func esperarSyncPanel(t *testing.T, panel *PanelHandler) {
	t.Helper()
	limite := time.Now().Add(2 * time.Second)
	for panel.syncEnCurso() {
		if time.Now().After(limite) {
			t.Fatal("el sync del panel no terminó")
		}
		time.Sleep(time.Millisecond)
	}
}

func TestPanelSyncMuestraProgresoEvitaDobleClicYResumeCambios(t *testing.T) {
	store := &fakePanelStore{
		items:     []watchlist.Item{itemDemo()},
		cobertura: &watchlist.Cobertura{Total: 6829, SinCPE: 6421},
		matches:   watchlist.MatchResult{Total: 347},
	}
	iniciado := make(chan struct{})
	liberar := make(chan struct{})
	syncer := &fakePanelSyncer{run: func(context.Context) (int, error) {
		store.cobertura = &watchlist.Cobertura{Total: 7108, SinCPE: 6699}
		store.matches = watchlist.MatchResult{Total: 350}
		close(iniciado)
		<-liberar
		return 279, nil
	}}
	panel := nuevoPanelTest(store, syncer)
	form := url.Values{"return_to": {"/?severidad=HIGH"}}

	rec := httptest.NewRecorder()
	panel.Sync(rec, formRequest(http.MethodPost, "/panel/sync", form))
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("POST status = %d: %s", rec.Code, rec.Body.String())
	}
	estado := rec.Header().Get("Location")
	if !strings.HasPrefix(estado, "/panel/sync?return_to=") {
		t.Fatalf("Location = %q", estado)
	}
	select {
	case <-iniciado:
	case <-time.After(2 * time.Second):
		t.Fatal("el sync no arrancó")
	}

	segunda := httptest.NewRecorder()
	panel.Sync(segunda, formRequest(http.MethodPost, "/panel/sync", form))
	if segunda.Code != http.StatusSeeOther {
		t.Fatalf("segundo POST status = %d: %s", segunda.Code, segunda.Body.String())
	}
	if syncer.calls != 1 {
		t.Fatalf("syncer.calls = %d, esperado 1", syncer.calls)
	}

	progreso := httptest.NewRecorder()
	panel.SyncStatus(progreso, httptest.NewRequest(http.MethodGet, estado, nil))
	cuerpo := progreso.Body.String()
	if progreso.Code != http.StatusOK {
		t.Fatalf("progreso status = %d: %s", progreso.Code, cuerpo)
	}
	for _, texto := range []string{
		`http-equiv="refresh"`,
		"url=/panel/sync?return_to=",
		"disabled",
		"Sincronizando…",
		"Sync en curso",
		"Se recarga sola",
		`role="status"`,
		"Sincronizando CVEs",
		`class="mascota mascota--loading sync-mascot"`,
		`aria-label="Ping sincronizando"`,
	} {
		if !strings.Contains(cuerpo, texto) {
			t.Fatalf("falta %q en el progreso: %s", texto, cuerpo)
		}
	}
	if strings.Contains(cuerpo, ">Sincronizar ahora</button>") {
		t.Fatalf("el botón no debe invitar a otro clic: %s", cuerpo)
	}
	if strings.Contains(cuerpo, `id="label"`) || strings.Contains(cuerpo, `id="desde"`) {
		t.Fatalf("la página de progreso no debe incluir formularios del panel: %s", cuerpo)
	}

	inicio := httptest.NewRecorder()
	panel.Home(inicio, httptest.NewRequest(http.MethodGet, "/?desde=2026-12-01", nil))
	inicioCuerpo := inicio.Body.String()
	if inicio.Code != http.StatusOK {
		t.Fatalf("home durante sync status = %d: %s", inicio.Code, inicioCuerpo)
	}
	for _, texto := range []string{
		"Sync en curso",
		"disabled",
		"Sincronizando…",
		`id="label"`,
		`value="2026-12-01"`,
		`role="status"`,
		"Sincronizando CVEs",
		`class="mascota mascota--loading resumen-ping"`,
		`aria-label="Ping sincronizando"`,
	} {
		if !strings.Contains(inicioCuerpo, texto) {
			t.Fatalf("falta %q en el panel durante la sync: %s", texto, inicioCuerpo)
		}
	}
	if strings.Contains(inicioCuerpo, `http-equiv="refresh"`) {
		t.Fatalf("el panel con formularios no debe recargarse solo: %s", inicioCuerpo)
	}

	close(liberar)
	esperarSyncPanel(t, panel)

	final := httptest.NewRecorder()
	panel.SyncStatus(final, httptest.NewRequest(http.MethodGet, estado, nil))
	if final.Code != http.StatusSeeOther {
		t.Fatalf("status final = %d: %s", final.Code, final.Body.String())
	}
	destino, err := url.Parse(final.Header().Get("Location"))
	if err != nil {
		t.Fatalf("Location inválida: %v", err)
	}
	q := destino.Query()
	if q.Get("severidad") != "HIGH" || q.Get("aviso") != "sync-ok" ||
		q.Get("nuevos") != "279" || q.Get("stack") != "3" {
		t.Fatalf("Location final = %q", destino.String())
	}

	home := httptest.NewRecorder()
	panel.Home(home, httptest.NewRequest(http.MethodGet, destino.String(), nil))
	if home.Code != http.StatusOK {
		t.Fatalf("home status = %d: %s", home.Code, home.Body.String())
	}
	if !strings.Contains(home.Body.String(), "Sincronización de CVEs completada: 279 nuevos · 3 nuevos en tu stack") {
		t.Fatalf("falta el resumen de cambios: %s", home.Body.String())
	}
}

func TestPanelSyncFalloReactivaBotonYExplicaError(t *testing.T) {
	store := &fakePanelStore{matches: watchlist.MatchResult{Total: 0}}
	syncer := &fakePanelSyncer{err: errors.New("sin red")}
	panel := nuevoPanelTest(store, syncer)

	rec := httptest.NewRecorder()
	panel.Sync(rec, formRequest(http.MethodPost, "/panel/sync", url.Values{"return_to": {"/"}}))
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("POST status = %d", rec.Code)
	}
	esperarSyncPanel(t, panel)

	estado := rec.Header().Get("Location")
	rec = httptest.NewRecorder()
	panel.SyncStatus(rec, httptest.NewRequest(http.MethodGet, estado, nil))
	if rec.Code != http.StatusBadGateway {
		t.Fatalf("status fallo = %d: %s", rec.Code, rec.Body.String())
	}
	cuerpo := rec.Body.String()
	for _, texto := range []string{"La sync falló", "sin red", ">Sincronizar ahora</button>"} {
		if !strings.Contains(cuerpo, texto) {
			t.Fatalf("falta %q en el error: %s", texto, cuerpo)
		}
	}
	if strings.Contains(cuerpo, "Sincronizando…") || strings.Contains(cuerpo, `aria-busy="true"`) ||
		strings.Contains(cuerpo, `http-equiv="refresh"`) {
		t.Fatalf("el error no debe quedar en estado de progreso: %s", cuerpo)
	}
}

func TestPanelUltimaSyncCompactaNoEmpujaSalir(t *testing.T) {
	inicio := time.Now().Add(-3 * time.Hour)
	fin := inicio.Add(5 * time.Minute)
	store := &fakePanelStore{
		items:   []watchlist.Item{itemDemo()},
		matches: watchlist.MatchResult{Total: 0},
		run: &watchlist.SyncRun{
			StartedAt: inicio, FinishedAt: &fin, Status: "ok", Items: 4458,
		},
	}
	rec := httptest.NewRecorder()
	nuevoPanelTest(store, &fakePanelSyncer{}).Home(rec,
		httptest.NewRequest(http.MethodGet, "/", nil))
	cuerpo := rec.Body.String()
	if !strings.Contains(cuerpo, "Última sync hace 3 h (4458)") {
		t.Fatalf("falta la frescura compacta: %s", cuerpo)
	}
	if strings.Contains(cuerpo, "en la última sync") {
		t.Fatalf("no debe volver el texto largo: %s", cuerpo)
	}
}

func TestPanelSyncConFuenteCaidaNoQuedaPegado(t *testing.T) {
	store := &fakePanelStore{matches: watchlist.MatchResult{Total: 0}}
	fallo := errors.New("NVD sin red")
	syncHandler := &CVESyncHandler{Service: cvesync.New(cvesync.Config{Days: 7, Client: fakeSyncError{err: fallo}})}
	panel := NewPanelHandler(store, syncHandler, time.UTC, nil, 0)

	rec := httptest.NewRecorder()
	panel.Sync(rec, formRequest(http.MethodPost, "/panel/sync", url.Values{"return_to": {"/"}}))
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("POST status = %d", rec.Code)
	}
	esperarSyncPanel(t, panel)
	estado := rec.Header().Get("Location")
	rec = httptest.NewRecorder()
	panel.SyncStatus(rec, httptest.NewRequest(http.MethodGet, estado, nil))
	if rec.Code != http.StatusBadGateway {
		t.Fatalf("status fallo = %d: %s", rec.Code, rec.Body.String())
	}
	cuerpo := rec.Body.String()
	for _, texto := range []string{
		"La sync falló", "NVD sin red", `>Sincronizar ahora</button>`,
	} {
		if !strings.Contains(cuerpo, texto) {
			t.Fatalf("falta %q tras el fallo: %s", texto, cuerpo)
		}
	}
	for _, bloqueado := range []string{
		`disabled`, `aria-busy="true"`, `http-equiv="refresh"`, "Sincronizando…",
	} {
		if strings.Contains(cuerpo, bloqueado) {
			t.Fatalf("el botón no debe quedar bloqueado (%q): %s", bloqueado, cuerpo)
		}
	}
}

func TestPanelSinEtiquetasQueCoincidanMuestraEstadoClaro(t *testing.T) {
	store := &fakePanelStore{
		items:     []watchlist.Item{itemDemo()},
		matches:   watchlist.MatchResult{Total: 0},
		cobertura: &watchlist.Cobertura{Total: 100, SinCPE: 0},
	}
	rec := httptest.NewRecorder()
	nuevoPanelTest(store, &fakePanelSyncer{}).Home(rec,
		httptest.NewRequest(http.MethodGet, "/", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d: %s", rec.Code, rec.Body.String())
	}
	cuerpo := rec.Body.String()
	for _, texto := range []string{
		"No hay CVEs que coincidan con tu stack.",
		`<span class="watchlist-count">0 CVEs</span>`,
	} {
		if !strings.Contains(cuerpo, texto) {
			t.Fatalf("falta %q sin coincidencias: %s", texto, cuerpo)
		}
	}
}
