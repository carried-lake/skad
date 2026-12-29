package handlers

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/fabian/skad/internal/cvesync"
	"github.com/fabian/skad/internal/nvd"
)

type fakeHTTPSource struct {
	recent func(ctx context.Context, since time.Time, maxResults int) ([]nvd.CVE, error)
}

func (f fakeHTTPSource) GetRecent(ctx context.Context, since time.Time, maxResults int) ([]nvd.CVE, error) {
	if f.recent != nil {
		return f.recent(ctx, since, maxResults)
	}
	return nil, nil
}

func (f fakeHTTPSource) GetByID(context.Context, string) (*nvd.CVE, error) {
	return nil, nil
}

func TestSyncHTTPRechazaMetodoNoPermitido(t *testing.T) {
	h := &CVESyncHandler{}
	rec := httptest.NewRecorder()
	h.Sync(rec, httptest.NewRequest(http.MethodGet, "/api/cves/sync", nil))

	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("status = %d, esperado 405", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "Método no permitido") {
		t.Fatalf("cuerpo = %q", rec.Body.String())
	}
}

func TestSyncHTTPConflictoEnCurso(t *testing.T) {
	iniciado := make(chan struct{})
	liberar := make(chan struct{})
	var once sync.Once
	h := &CVESyncHandler{Service: cvesync.New(cvesync.Config{
		Client: fakeHTTPSource{recent: func(context.Context, time.Time, int) ([]nvd.CVE, error) {
			once.Do(func() { close(iniciado) })
			<-liberar
			return nil, nil
		}},
		Days: 7,
	})}

	primera := httptest.NewRecorder()
	primeraDone := make(chan struct{})
	go func() {
		h.Sync(primera, httptest.NewRequest(http.MethodPost, "/api/cves/sync", nil))
		close(primeraDone)
	}()
	select {
	case <-iniciado:
	case <-time.After(2 * time.Second):
		t.Fatal("el primer sync no arrancó")
	}

	segunda := httptest.NewRecorder()
	h.Sync(segunda, httptest.NewRequest(http.MethodPost, "/api/cves/sync", nil))
	if segunda.Code != http.StatusConflict {
		t.Fatalf("segundo sync status = %d, esperado 409: %s", segunda.Code, segunda.Body.String())
	}
	if !strings.Contains(segunda.Body.String(), "Ya hay una sincronización de CVEs en curso") {
		t.Fatalf("cuerpo 409 = %q", segunda.Body.String())
	}

	close(liberar)
	select {
	case <-primeraDone:
	case <-time.After(2 * time.Second):
		t.Fatal("el primer sync no terminó")
	}
	if primera.Code != http.StatusOK {
		t.Fatalf("primer sync status = %d, esperado 200: %s", primera.Code, primera.Body.String())
	}
}

func TestSyncHTTPErrorInterno(t *testing.T) {
	h := &CVESyncHandler{Service: cvesync.New(cvesync.Config{
		Client: fakeHTTPSource{recent: func(context.Context, time.Time, int) ([]nvd.CVE, error) {
			return nil, errors.New("NVD caído")
		}},
		Days: 7,
	})}
	rec := httptest.NewRecorder()
	h.Sync(rec, httptest.NewRequest(http.MethodPost, "/api/cves/sync", nil))

	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("status = %d, esperado 500", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "Error interno") {
		t.Fatalf("cuerpo = %q", rec.Body.String())
	}
}

func TestCVESyncHTTPRespondeJSONDeReporte(t *testing.T) {
	h := &CVESyncHandler{Service: cvesync.New(cvesync.Config{Client: fakeHTTPSource{}, Days: 7})}
	rec := httptest.NewRecorder()
	h.Sync(rec, httptest.NewRequest(http.MethodPost, "/api/cves/sync", nil))

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, esperado 200: %s", rec.Code, rec.Body.String())
	}
	if ct := rec.Header().Get("Content-Type"); ct != "application/json" {
		t.Fatalf("Content-Type = %q, esperado application/json", ct)
	}
	var body map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("JSON inválido: %v", err)
	}
	if body["sincronizados"] != float64(0) {
		t.Errorf("sincronizados = %v", body["sincronizados"])
	}
	if body["degradado"] != false {
		t.Errorf("degradado = %v", body["degradado"])
	}
}

type fakeSyncError struct{ err error }

func (f fakeSyncError) GetRecent(context.Context, time.Time, int) ([]nvd.CVE, error) {
	return nil, f.err
}

func (f fakeSyncError) GetByID(context.Context, string) (*nvd.CVE, error) {
	return nil, f.err
}
