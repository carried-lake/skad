package handlers

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

type fakePinger struct {
	err   error
	block bool
}

func (p fakePinger) Ping(ctx context.Context) error {
	if p.block {
		<-ctx.Done()
		return ctx.Err()
	}
	return p.err
}

func TestHealthHandlerOK(t *testing.T) {
	h := &HealthHandler{Pool: fakePinger{}}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/health", nil))

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, quiero %d", rec.Code, http.StatusOK)
	}
	if got, want := strings.TrimSpace(rec.Body.String()), `{"status":"ok"}`; got != want {
		t.Fatalf("body = %q, quiero %q", got, want)
	}
	if got := rec.Header().Get("Content-Type"); got != "application/json" {
		t.Fatalf("Content-Type = %q", got)
	}
}

func TestHealthHandlerBaseCaida(t *testing.T) {
	h := &HealthHandler{Pool: fakePinger{err: errors.New("conexión rechazada")}}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/health", nil))

	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, quiero %d", rec.Code, http.StatusServiceUnavailable)
	}
	if got, want := strings.TrimSpace(rec.Body.String()), `{"status":"unavailable"}`; got != want {
		t.Fatalf("body = %q, quiero %q", got, want)
	}
}

func TestHealthHandlerRespetaTimeout(t *testing.T) {
	h := &HealthHandler{Pool: fakePinger{block: true}, Timeout: 20 * time.Millisecond}

	start := time.Now()
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/health", nil))
	elapsed := time.Since(start)

	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, quiero %d", rec.Code, http.StatusServiceUnavailable)
	}
	if elapsed > time.Second {
		t.Fatalf("health tardó %s; el timeout no se aplicó", elapsed)
	}
}

func TestHealthHandlerRechazaMetodoNoGET(t *testing.T) {
	h := &HealthHandler{Pool: fakePinger{}}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/health", nil))

	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("status = %d, quiero %d", rec.Code, http.StatusMethodNotAllowed)
	}
}
