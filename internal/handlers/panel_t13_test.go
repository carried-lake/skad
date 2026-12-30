package handlers

import (
	"bytes"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/fabian/skad/internal/ingest"
)

func panelConDetalle(store *fakePanelStore, mostrar bool) *PanelHandler {
	panel := nuevoPanelTest(store, &fakePanelSyncer{})
	panel.MostrarDetalleTecnico = mostrar
	return panel
}

func TestDetalleTecnicoHomeSegunBind(t *testing.T) {
	const secreto = "falla interna secreta"

	store := &fakePanelStore{listErr: errors.New(secreto)}
	publico := panelConDetalle(store, false)
	rec := httptest.NewRecorder()
	publico.Home(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("status público = %d", rec.Code)
	}
	cuerpo := rec.Body.String()
	if !strings.Contains(cuerpo, "No se pudo leer la base de datos") {
		t.Fatalf("falta mensaje en español: %s", cuerpo)
	}
	if strings.Contains(cuerpo, secreto) || strings.Contains(cuerpo, "Detalle técnico") {
		t.Fatalf("bind público filtró detalle técnico: %s", cuerpo)
	}

	loopback := panelConDetalle(store, true)
	rec = httptest.NewRecorder()
	loopback.Home(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	cuerpo = rec.Body.String()
	if !strings.Contains(cuerpo, secreto) || !strings.Contains(cuerpo, "Detalle técnico") {
		t.Fatalf("bind loopback debía mostrar detalle: %s", cuerpo)
	}
}

func TestDetalleTecnicoOtrasVistas(t *testing.T) {
	const secreto = "detalle-super-secreto"

	t.Run("detalle CVE", func(t *testing.T) {
		store := &fakePanelStore{detalleErr: errors.New(secreto)}
		rec := httptest.NewRecorder()
		panelConDetalle(store, false).Detalle(rec,
			httptest.NewRequest(http.MethodGet, "/cves/CVE-2026-1", nil))
		if rec.Code != http.StatusInternalServerError {
			t.Fatalf("status = %d", rec.Code)
		}
		if strings.Contains(rec.Body.String(), secreto) || strings.Contains(rec.Body.String(), "Detalle técnico") {
			t.Fatalf("detalle CVE filtró error crudo: %s", rec.Body.String())
		}
	})

	t.Run("sync", func(t *testing.T) {
		store := &fakePanelStore{}
		panel := panelConDetalle(store, false)
		panel.finalizarSyncPanel(errors.New(secreto), 0, 0)
		rec := httptest.NewRecorder()
		panel.SyncStatus(rec, httptest.NewRequest(http.MethodGet, "/panel/sync?return_to=/", nil))
		if rec.Code != http.StatusBadGateway {
			t.Fatalf("status = %d", rec.Code)
		}
		if strings.Contains(rec.Body.String(), secreto) || strings.Contains(rec.Body.String(), "Detalle técnico") {
			t.Fatalf("sync filtró error crudo: %s", rec.Body.String())
		}
	})

	t.Run("baja watchlist", func(t *testing.T) {
		store := &fakePanelStore{deleteErr: errors.New(secreto)}
		rec := httptest.NewRecorder()
		panelConDetalle(store, false).BorrarWatchlist(rec,
			formRequest(http.MethodPost, "/watchlist/id/delete", url.Values{"return_to": {"/"}}))
		if rec.Code != http.StatusInternalServerError {
			t.Fatalf("status = %d", rec.Code)
		}
		if strings.Contains(rec.Body.String(), secreto) || strings.Contains(rec.Body.String(), "Detalle técnico") {
			t.Fatalf("baja filtró error crudo: %s", rec.Body.String())
		}
	})

	t.Run("maquinas", func(t *testing.T) {
		store := &fakePanelStore{scansErr: errors.New(secreto)}
		rec := httptest.NewRecorder()
		panelConDetalle(store, false).Maquinas(rec,
			httptest.NewRequest(http.MethodGet, "/maquinas", nil))
		if rec.Code != http.StatusInternalServerError {
			t.Fatalf("status = %d", rec.Code)
		}
		if strings.Contains(rec.Body.String(), secreto) || strings.Contains(rec.Body.String(), "Detalle técnico") {
			t.Fatalf("maquinas filtró error crudo: %s", rec.Body.String())
		}
	})

	t.Run("detalle maquina", func(t *testing.T) {
		store := &fakePanelStore{maquinaDetalles: map[string]ingest.ScanDetail{}, maquinaDetalleErr: errors.New(secreto)}
		req := httptest.NewRequest(http.MethodGet, "/maquinas/ci-web-01", nil)
		req.SetPathValue("host", "ci-web-01")
		rec := httptest.NewRecorder()
		panelConDetalle(store, false).Maquina(rec, req)
		if rec.Code != http.StatusInternalServerError {
			t.Fatalf("status = %d", rec.Code)
		}
		if strings.Contains(rec.Body.String(), secreto) || strings.Contains(rec.Body.String(), "Detalle técnico") {
			t.Fatalf("maquina filtró error crudo: %s", rec.Body.String())
		}
	})

	t.Run("404 sin detalle", func(t *testing.T) {
		rec := httptest.NewRecorder()
		panelConDetalle(&fakePanelStore{}, false).NoEncontrado(rec,
			httptest.NewRequest(http.MethodGet, "/no-existe", nil))
		if rec.Code != http.StatusNotFound {
			t.Fatalf("status = %d", rec.Code)
		}
		if strings.Contains(rec.Body.String(), "Detalle técnico") {
			t.Fatalf("404 no debe incluir detalle técnico: %s", rec.Body.String())
		}
	})
}

func TestDetalleTecnicoOcultoSeRegistraEnLog(t *testing.T) {
	var buf bytes.Buffer
	anterior := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() { slog.SetDefault(anterior) })

	const secreto = "error-base-para-log"
	store := &fakePanelStore{listErr: errors.New(secreto)}
	rec := httptest.NewRecorder()
	panelConDetalle(store, false).Home(rec, httptest.NewRequest(http.MethodGet, "/", nil))

	logueado := buf.String()
	if !strings.Contains(logueado, secreto) {
		t.Fatalf("el error oculto no quedó en el log: %q", logueado)
	}
	if strings.Contains(logueado, clavePanelTest) || strings.Contains(logueado, "panel_session") {
		t.Fatalf("el log filtró credenciales: %q", logueado)
	}
	if strings.Contains(rec.Body.String(), secreto) {
		t.Fatalf("el HTML público contiene el error crudo: %s", rec.Body.String())
	}
}
