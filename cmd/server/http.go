package main

import (
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/fabian/skad/internal/handlers"
)

const (
	serverReadHeaderTimeout = 5 * time.Second
	serverReadTimeout       = 30 * time.Second
	// Los syncs manuales corren dentro del handler (NVD puede paginar y
	// respetar rate limits); el timeout debe dejarlos terminar.
	serverWriteTimeout = 5 * time.Minute
	serverIdleTimeout  = 60 * time.Second
)

func newHTTPServer(addr string, handler http.Handler) *http.Server {
	return &http.Server{
		Addr:              addr,
		Handler:           handler,
		ReadHeaderTimeout: serverReadHeaderTimeout,
		ReadTimeout:       serverReadTimeout,
		WriteTimeout:      serverWriteTimeout,
		IdleTimeout:       serverIdleTimeout,
	}
}

type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (r *statusRecorder) WriteHeader(code int) {
	r.status = code
	r.ResponseWriter.WriteHeader(code)
}

func (r *statusRecorder) Unwrap() http.ResponseWriter {
	return r.ResponseWriter
}

func conMetricas(next http.Handler, metrics *handlers.Metrics) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/metrics" {
			next.ServeHTTP(w, r)
			return
		}
		inicio := time.Now()
		rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
		next.ServeHTTP(rec, r)
		metrics.ObserveRequest(r.Method, rutaMetrica(r.Pattern), rec.status, time.Since(inicio))
	})
}

func rutaMetrica(patron string) string {
	if patron == "" {
		return "other"
	}
	if i := strings.IndexByte(patron, ' '); i >= 0 {
		patron = patron[i+1:]
	}
	switch patron {
	case "", "/":
		return "other"
	case "/{$}":
		return "/"
	default:
		return patron
	}
}

func instrumentarIngesta(metrics *handlers.Metrics, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
		next(rec, r)
		metrics.ObserveIngest(rec.status >= 200 && rec.status < 300)
	}
}

func logRequests(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
		next.ServeHTTP(rec, r)
		slog.Info("petición",
			"método", r.Method,
			"ruta", r.URL.Path,
			"status", rec.status,
			"duracion", time.Since(start))
	})
}
