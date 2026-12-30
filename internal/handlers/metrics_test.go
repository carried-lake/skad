package handlers

import (
	"bytes"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestMetricsRegistro(t *testing.T) {
	m := NewMetrics()
	m.ObserveRequest("GET", "/health", 200, 100*time.Millisecond)
	m.ObserveRequest("GET", "/health", 200, 150*time.Millisecond)
	m.ObserveRequest("POST", "/api/scans", 409, 500*time.Millisecond)
	m.ObserveIngest(true)
	m.ObserveIngest(true)
	m.ObserveIngest(false)
	m.ObserveHealth(125*time.Millisecond, true)
	m.ObserveHealth(250*time.Millisecond, false)

	var buf bytes.Buffer
	if _, err := m.WriteTo(&buf); err != nil {
		t.Fatalf("WriteTo: %v", err)
	}
	salida := buf.String()
	for _, esperado := range []string{
		"# TYPE skad_http_requests_total counter",
		`skad_http_requests_total{method="POST",route="/api/scans",status="409"} 1`,
		`skad_http_requests_total{method="GET",route="/health",status="200"} 2`,
		`skad_http_request_duration_seconds_sum{route="/api/scans"} 0.5`,
		`skad_http_request_duration_seconds_count{route="/health"} 2`,
		`skad_scans_ingested_total{result="accepted"} 2`,
		`skad_scans_ingested_total{result="rejected"} 1`,
		"skad_health_db_ping_seconds 0.25",
		"skad_health_db_up 0",
	} {
		if !strings.Contains(salida, esperado) {
			t.Fatalf("falta %q en:\n%s", esperado, salida)
		}
	}
	if strings.Index(salida, `route="/api/scans"`) > strings.Index(salida, `route="/health"`) {
		t.Fatal("las series deben salir ordenadas por ruta")
	}

	m.ObserveRequest("GET", "a\"b\\c\nd", 500, 0)
	buf.Reset()
	if _, err := m.WriteTo(&buf); err != nil {
		t.Fatalf("WriteTo escaping: %v", err)
	}
	if !strings.Contains(buf.String(), `route="a\"b\\c\nd"`) {
		t.Fatalf("etiqueta sin escapar: %s", buf.String())
	}
}

func TestMetricsHandler(t *testing.T) {
	m := NewMetrics()
	m.ObserveRequest("GET", "/health", 200, time.Millisecond)
	h := NewMetricsHandler(m, "secreto")

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	req.Header.Set("Authorization", "Bearer secreto")
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status autorizado = %d", rec.Code)
	}
	if got := rec.Header().Get("Content-Type"); got != "text/plain; version=0.0.4; charset=utf-8" {
		t.Fatalf("Content-Type = %q", got)
	}
	if rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("Cache-Control = %q", rec.Header().Get("Cache-Control"))
	}
	for _, esperado := range []string{
		"skad_http_requests_total", "skad_scans_ingested_total",
		"skad_health_db_ping_seconds", "skad_health_db_up",
	} {
		if !strings.Contains(rec.Body.String(), esperado) {
			t.Fatalf("respuesta sin %q: %s", esperado, rec.Body.String())
		}
	}

	for _, auth := range []string{"", "Bearer malo", "Basic secreto"} {
		rec = httptest.NewRecorder()
		req = httptest.NewRequest(http.MethodGet, "/metrics", nil)
		if auth != "" {
			req.Header.Set("Authorization", auth)
		}
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("auth %q status = %d, quiero 401", auth, rec.Code)
		}
		if !strings.Contains(rec.Header().Get("WWW-Authenticate"), "Bearer") {
			t.Fatalf("auth %q sin WWW-Authenticate", auth)
		}
		if strings.Contains(rec.Body.String(), "skad_") {
			t.Fatalf("auth %q filtró métricas: %s", auth, rec.Body.String())
		}
	}

	sinClave := NewMetricsHandler(m, "")
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/metrics", nil)
	req.Header.Set("Authorization", "Bearer ")
	sinClave.ServeHTTP(rec, req)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("sin API_KEY status = %d, quiero 503", rec.Code)
	}
	if strings.Contains(rec.Body.String(), "skad_") {
		t.Fatalf("sin API_KEY filtró métricas: %s", rec.Body.String())
	}

	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/metrics", nil)
	req.Header.Set("Authorization", "Bearer secreto")
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST status = %d, quiero 405", rec.Code)
	}
}

func TestHealthHandlerOnPing(t *testing.T) {
	var duracion time.Duration
	var llamado bool
	var ok bool
	h := &HealthHandler{
		Pool: fakePinger{},
		OnPing: func(d time.Duration, up bool) {
			llamado = true
			duracion = d
			ok = up
		},
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/health", nil))
	if !llamado || !ok || duracion < 0 {
		t.Fatalf("OnPing ok = %v/%v/%s", llamado, ok, duracion)
	}

	llamado = false
	h.Pool = fakePinger{err: errors.New("caída")}
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/health", nil))
	if rec.Code != http.StatusServiceUnavailable || !llamado || ok {
		t.Fatalf("OnPing fallo = llamado:%v ok:%v status:%d", llamado, ok, rec.Code)
	}
}
