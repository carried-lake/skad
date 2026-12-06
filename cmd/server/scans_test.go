package main

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestRutaScansRegistrada(t *testing.T) {
	mux := http.NewServeMux()
	registrarScans(mux, "clave-prueba", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})

	_, patron := mux.Handler(httptest.NewRequest(http.MethodPost, "/api/scans", nil))
	if patron != "POST /api/scans" {
		t.Fatalf("patrón = %q, quiero POST /api/scans", patron)
	}
}

func TestIngestHandlerSinAPIKey(t *testing.T) {
	llamado := false
	mux := http.NewServeMux()
	registrarScans(mux, "", func(w http.ResponseWriter, r *http.Request) {
		llamado = true
	})

	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/scans", nil))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, quiero 503", rec.Code)
	}
	if llamado {
		t.Fatal("no debía llegar al handler sin API_KEY")
	}
}

func TestIngestHandlerTokenInvalido(t *testing.T) {
	llamado := false
	mux := http.NewServeMux()
	registrarScans(mux, "clave-secreta", func(w http.ResponseWriter, r *http.Request) {
		llamado = true
		w.WriteHeader(http.StatusNoContent)
	})

	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/scans", nil))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("sin token: status = %d, quiero 401", rec.Code)
	}
	if rec.Header().Get("WWW-Authenticate") == "" {
		t.Fatal("falta el challenge Bearer")
	}

	rec = httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/scans", nil)
	req.Header.Set("Authorization", "Bearer incorrecto")
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized || llamado {
		t.Fatalf("token inválido: status = %d, llamado = %v", rec.Code, llamado)
	}

	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/api/scans", nil)
	req.Header.Set("Authorization", "Bearer clave-secreta")
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusNoContent || !llamado {
		t.Fatalf("token válido: status = %d, llamado = %v", rec.Code, llamado)
	}
}
