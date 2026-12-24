package handlers

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/fabian/skad/internal/ingest"
)

type fakeScanStore struct {
	calls      int
	payload    ingest.Payload
	result     ingest.Result
	err        error
	touchCalls []string
	touchErr   error
}

func (f *fakeScanStore) IngestScan(_ context.Context, payload ingest.Payload) (ingest.Result, error) {
	f.calls++
	f.payload = payload
	return f.result, f.err
}

func (f *fakeScanStore) TouchHostSeen(_ context.Context, host string) error {
	f.touchCalls = append(f.touchCalls, host)
	return f.touchErr
}

const scanValido = `{
	"contract_version": 2,
	"host": "ci-web-01",
	"agent_id": "0b0e7c2d-3d5a-4d6e-9b0f-8f5f4a1c2d3e",
	"scanned_at": "2026-12-06T18:00:00Z",
	"services": [
		{"name": "apache2", "cpe": {"vendor": "apache", "product": "http_server"}},
		{"name": "sin-cpe"}
	],
	"sources": [{"name": "osv", "updated_at": "2026-12-06T17:00:00Z"}]
}`

func TestIngestHandlerExito(t *testing.T) {
	store := &fakeScanStore{result: ingest.Result{
		Host: "ci-web-01", ScannedAt: time.Date(2026, 12, 6, 18, 0, 0, 0, time.UTC),
		Services: 10, Mapped: 7, Unmapped: 3, Replaced: 7,
		Warnings: []string{"servicio duplicado: ci-web-01/nginx"},
	}}
	handler := &ScansHandler{Store: store}

	req := httptest.NewRequest(http.MethodPost, "/api/scans", strings.NewReader(scanValido))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	handler.Ingest(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d: %s", rec.Code, rec.Body.String())
	}
	if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
		t.Fatalf("Content-Type = %q", ct)
	}
	var resp ingest.Result
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("JSON: %v", err)
	}
	if resp.Host != "ci-web-01" || resp.Services != 10 || resp.Mapped != 7 ||
		resp.Unmapped != 3 || resp.Replaced != 7 || len(resp.Warnings) != 1 {
		t.Fatalf("respuesta = %+v", resp)
	}
	if store.calls != 1 || store.payload.Host != "ci-web-01" ||
		len(store.payload.Services) != 2 {
		t.Fatalf("payload recibido = %+v", store.payload)
	}
	if len(store.touchCalls) != 1 || store.touchCalls[0] != "ci-web-01" {
		t.Fatalf("contactos registrados = %v, quiero ci-web-01", store.touchCalls)
	}
}

func TestIngestHandlerContrato(t *testing.T) {
	casos := []struct {
		name   string
		body   string
		quiere string
	}{
		{"json inválido", `{`, "contrato"},
		{"sin host", `{"contract_version":2,"agent_id":"0b0e7c2d-3d5a-4d6e-9b0f-8f5f4a1c2d3e","scanned_at":"2026-12-06T18:00:00Z","services":[]}`, "host"},
		{"sin agent_id", `{"contract_version":2,"host":"ci-web-01","scanned_at":"2026-12-06T18:00:00Z","services":[]}`, "agent_id"},
		{"versión desconocida", `{"contract_version":99,"host":"ci-web-01","agent_id":"0b0e7c2d-3d5a-4d6e-9b0f-8f5f4a1c2d3e","scanned_at":"2026-12-06T18:00:00Z","services":[]}`, "99"},
		{"versión 1", `{"contract_version":1,"host":"ci-web-01","agent_id":"0b0e7c2d-3d5a-4d6e-9b0f-8f5f4a1c2d3e","scanned_at":"2026-12-06T18:00:00Z","services":[]}`, "1"},
		{"sin fecha", `{"contract_version":2,"host":"ci-web-01","agent_id":"0b0e7c2d-3d5a-4d6e-9b0f-8f5f4a1c2d3e","services":[]}`, "scanned_at"},
		{"servicio inválido", `{"contract_version":2,"host":"ci-web-01","agent_id":"0b0e7c2d-3d5a-4d6e-9b0f-8f5f4a1c2d3e","scanned_at":"2026-12-06T18:00:00Z","services":[{"name":"a/b"}]}`, "servicio"},
	}

	for _, caso := range casos {
		t.Run(caso.name, func(t *testing.T) {
			store := &fakeScanStore{}
			rec := httptest.NewRecorder()
			req := httptest.NewRequest(http.MethodPost, "/api/scans", strings.NewReader(caso.body))
			(&ScansHandler{Store: store}).Ingest(rec, req)

			if rec.Code != http.StatusBadRequest {
				t.Fatalf("status = %d: %s", rec.Code, rec.Body.String())
			}
			if !strings.Contains(rec.Body.String(), caso.quiere) {
				t.Fatalf("body = %q, quiero que nombre %q", rec.Body.String(), caso.quiere)
			}
			if store.calls != 0 {
				t.Fatal("no debía llamar al store con un contrato inválido")
			}
		})
	}
}

func TestIngestHandlerCuerpoGrande(t *testing.T) {
	store := &fakeScanStore{}
	body := `{"contract_version":2,"host":"ci-web-01","agent_id":"0b0e7c2d-3d5a-4d6e-9b0f-8f5f4a1c2d3e","scanned_at":"2026-12-06T18:00:00Z","padding":"` +
		strings.Repeat("a", (8<<20)+1) + `","services":[]}`

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/scans", bytes.NewReader([]byte(body)))
	(&ScansHandler{Store: store}).Ingest(rec, req)

	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("status = %d, quiero 413: %s", rec.Code, rec.Body.String())
	}
	if store.calls != 0 {
		t.Fatal("no debía llamar al store con el cuerpo demasiado grande")
	}
}

func TestScansHandlerOSInvalido400(t *testing.T) {
	store := &fakeScanStore{}
	body := `{
		"contract_version": 2,
		"host": "ci-web-01",
		"agent_id": "0b0e7c2d-3d5a-4d6e-9b0f-8f5f4a1c2d3e",
		"scanned_at": "2026-12-06T18:00:00Z",
		"services": [],
		"os_name": "` + strings.Repeat("a", 201) + `"
	}`
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/scans", strings.NewReader(body))
	(&ScansHandler{Store: store}).Ingest(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, quiero 400: %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "os_name") {
		t.Fatalf("body = %q, quiero que nombre os_name", rec.Body.String())
	}
	if store.calls != 0 {
		t.Fatal("no debía llamar al store con SO inválido")
	}
}

func TestScansHandlerHallazgoInvalido400(t *testing.T) {
	casos := []struct {
		name string
		body string
	}{
		{"findings ausente", `{
			"contract_version": 3,
			"host": "ci-web-01",
			"agent_id": "0b0e7c2d-3d5a-4d6e-9b0f-8f5f4a1c2d3e",
			"scanned_at": "2026-12-06T18:00:00Z",
			"services": []
		}`},
		{"key duplicada", `{
			"contract_version": 3,
			"host": "ci-web-01",
			"agent_id": "0b0e7c2d-3d5a-4d6e-9b0f-8f5f4a1c2d3e",
			"scanned_at": "2026-12-06T18:00:00Z",
			"services": [],
			"findings": [
				{"key":"k","cve_id":"CVE-1","service":"a","version":"1","severity":"ALTA","evidence":"ok"},
				{"key":"k","cve_id":"CVE-2","service":"b","version":"2","severity":"BAJA","evidence":"ok"}
			]
		}`},
	}
	for _, caso := range casos {
		t.Run(caso.name, func(t *testing.T) {
			store := &fakeScanStore{}
			rec := httptest.NewRecorder()
			req := httptest.NewRequest(http.MethodPost, "/api/scans", strings.NewReader(caso.body))
			(&ScansHandler{Store: store}).Ingest(rec, req)
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("status = %d, quiero 400: %s", rec.Code, rec.Body.String())
			}
			if !strings.Contains(rec.Body.String(), "hallazgo") &&
				!strings.Contains(rec.Body.String(), "findings") {
				t.Fatalf("body = %q, quiero que nombre el hallazgo", rec.Body.String())
			}
			if store.calls != 0 {
				t.Fatal("no debía llamar al store con un hallazgo inválido")
			}
		})
	}
}

func TestIngestHandlerConflicto(t *testing.T) {
	for _, err := range []error{ingest.ErrStale, ingest.ErrEtiquetaConflicto, ingest.ErrAgenteConflicto} {
		store := &fakeScanStore{err: err}
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/api/scans", strings.NewReader(scanValido))
		(&ScansHandler{Store: store}).Ingest(rec, req)

		if rec.Code != http.StatusConflict {
			t.Fatalf("%v: status = %d, quiero 409", err, rec.Code)
		}
		if len(store.touchCalls) != 1 || store.touchCalls[0] != "ci-web-01" {
			t.Fatalf("%v: contacto no registrado antes del rechazo: %v", err, store.touchCalls)
		}
	}
	store := &fakeScanStore{err: context.DeadlineExceeded}
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/scans", strings.NewReader(scanValido))
	(&ScansHandler{Store: store}).Ingest(rec, req)
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("error inesperado: status = %d", rec.Code)
	}

	store = &fakeScanStore{touchErr: errors.New("db caída")}
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/api/scans", strings.NewReader(scanValido))
	(&ScansHandler{Store: store}).Ingest(rec, req)
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("fallo de contacto status = %d, quiero 500", rec.Code)
	}
	if store.calls != 0 {
		t.Fatal("no debía ingerir si falló last_seen")
	}
}

func TestScansHandlerTriageInvalido400(t *testing.T) {
	store := &fakeScanStore{}
	body := `{
		"contract_version": 3,
		"host": "ci-web-01",
		"agent_id": "0b0e7c2d-3d5a-4d6e-9b0f-8f5f4a1c2d3e",
		"scanned_at": "2026-12-06T18:00:00Z",
		"services": [],
		"findings": [],
		"triage": [{"key":"k","state":"ignorado","updated_at":"2026-12-06T18:00:00Z"}]
	}`
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/scans", strings.NewReader(body))
	(&ScansHandler{Store: store}).Ingest(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, quiero 400: %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "triage") {
		t.Fatalf("body = %q, quiero que nombre triage", rec.Body.String())
	}
	if store.calls != 0 {
		t.Fatal("no debía ingerir con triage inválido")
	}
}
