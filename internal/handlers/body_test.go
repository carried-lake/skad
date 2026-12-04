package handlers

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestCrearCVEReportaBodyDemasiadoGrande(t *testing.T) {
	h := &CVEsHandler{}

	// 10 MiB, como pide la aceptación del límite de servidor.
	body := bytes.NewBufferString(`{"cve_id":"` + strings.Repeat("a", 10<<20) + `"}`)
	req := httptest.NewRequest(http.MethodPost, "/api/cves", body)
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()

	h.Crear(rec, req)

	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("status = %d, quiero %d", rec.Code, http.StatusRequestEntityTooLarge)
	}
	if !strings.Contains(rec.Body.String(), "demasiado grande") {
		t.Fatalf("body = %q, quiero un mensaje de cuerpo demasiado grande", rec.Body.String())
	}
}

func TestCrearNoticiaReportaBodyDemasiadoGrande(t *testing.T) {
	h := &NoticiasHandler{}

	body := bytes.NewBufferString(`{"hn_id":1,"titulo":"` + strings.Repeat("a", 10<<20) + `"}`)
	req := httptest.NewRequest(http.MethodPost, "/api/noticias", body)
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()

	h.Crear(rec, req)

	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("status = %d, quiero %d", rec.Code, http.StatusRequestEntityTooLarge)
	}
	if !strings.Contains(rec.Body.String(), "demasiado grande") {
		t.Fatalf("body = %q, quiero un mensaje de cuerpo demasiado grande", rec.Body.String())
	}
}

func TestCrearCVEConBodyChicoInvalidoSigueSiendo400(t *testing.T) {
	h := &CVEsHandler{}
	req := httptest.NewRequest(http.MethodPost, "/api/cves", strings.NewReader(`{`))
	rec := httptest.NewRecorder()

	h.Crear(rec, req)

	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, quiero %d", rec.Code, http.StatusBadRequest)
	}
}
