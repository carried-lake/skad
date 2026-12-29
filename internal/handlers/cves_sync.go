package handlers

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"

	"github.com/fabian/skad/internal/cvesync"
)

// SyncResponse es la respuesta observable del sync de CVEs.
type SyncResponse = cvesync.Report

type CVESyncHandler struct {
	Service *cvesync.Service
}

func (h *CVESyncHandler) Sync(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Método no permitido", http.StatusMethodNotAllowed)
		return
	}

	_, err := h.Service.Run(r.Context())
	if errors.Is(err, cvesync.ErrSyncEnCurso) {
		http.Error(w, "Ya hay una sincronización de CVEs en curso", http.StatusConflict)
		return
	}
	if err != nil {
		slog.Error("sincronizar cves", "error", err)
		http.Error(w, "Error interno", http.StatusInternalServerError)
		return
	}

	writeSyncResponse(w, h.Service.Report())
}

func writeSyncResponse(w http.ResponseWriter, report SyncResponse) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(report)
}

func (h *CVESyncHandler) Run(ctx context.Context) (int, error) {
	n, err := h.Service.Run(ctx)
	if errors.Is(err, cvesync.ErrSyncEnCurso) {
		return 0, ErrSyncEnCurso
	}
	return n, err
}

func (h *CVESyncHandler) Backfill(ctx context.Context, limit int) (int, error) {
	return h.Service.Backfill(ctx, limit)
}

func (h *CVESyncHandler) Report() SyncResponse {
	return h.Service.Report()
}
