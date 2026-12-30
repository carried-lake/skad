package handlers

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"time"
)

// defaultHealthTimeout acota el ping a la base para que /health no cuelgue si
// el servidor de base de datos no responde.
const defaultHealthTimeout = 2 * time.Second

type pinger interface {
	Ping(ctx context.Context) error
}

// HealthHandler responde liveness + readiness. El 200 confirma que la base
// respondió al ping; el 503 indica que la API está viva pero no puede atender
// consultas.
type HealthHandler struct {
	Pool    pinger
	Timeout time.Duration
	OnPing  func(time.Duration, bool)
}

func (h *HealthHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Método no permitido", http.StatusMethodNotAllowed)
		return
	}

	timeout := h.Timeout
	if timeout <= 0 {
		timeout = defaultHealthTimeout
	}

	ctx, cancel := context.WithTimeout(r.Context(), timeout)
	defer cancel()

	w.Header().Set("Content-Type", "application/json")

	inicio := time.Now()
	err := h.Pool.Ping(ctx)
	if h.OnPing != nil {
		h.OnPing(time.Since(inicio), err == nil)
	}
	if err != nil {
		slog.Warn("health: base de datos no disponible", "error", err)
		w.WriteHeader(http.StatusServiceUnavailable)
		json.NewEncoder(w).Encode(map[string]string{"status": "unavailable"})
		return
	}

	json.NewEncoder(w).Encode(map[string]string{"status": "ok"})
}
