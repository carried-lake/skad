package handlers

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"

	"github.com/fabian/skad/internal/ingest"
)

const maxScanBytes int64 = 8 << 20

type ScanIngester interface {
	IngestScan(ctx context.Context, payload ingest.Payload) (ingest.Result, error)
	TouchHostSeen(ctx context.Context, host string) error
}

type ScansHandler struct {
	Store  ScanIngester
	OnScan func(host string)
}

// Ingest recibe el JSON del escáner, valida el contrato y persiste el escaneo.
func (h *ScansHandler) Ingest(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Método no permitido", http.StatusMethodNotAllowed)
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, maxScanBytes)
	principal := scanPrincipalFromContext(r.Context())
	if principal.Host != "" {
		if err := h.Store.TouchHostSeen(r.Context(), principal.Host); err != nil {
			slog.Error("registrar contacto de agente", "host", principal.Host, "error", err)
			http.Error(w, "Error interno", http.StatusInternalServerError)
			return
		}
	}
	payload, err := ingest.Decode(r.Body)
	if err != nil {
		responderErrorIngesta(w, err)
		return
	}

	if principal.Host != "" && payload.Host != principal.Host {
		http.Error(w, fmt.Sprintf(
			"token de agente del host %s no autoriza ingerir el host %s",
			principal.Host, payload.Host), http.StatusForbidden)
		return
	}
	if principal.Host == "" {
		if err := h.Store.TouchHostSeen(r.Context(), payload.Host); err != nil {
			slog.Error("registrar contacto de admin", "host", payload.Host, "error", err)
			http.Error(w, "Error interno", http.StatusInternalServerError)
			return
		}
	}

	resultado, err := h.Store.IngestScan(r.Context(), payload)
	if err != nil {
		responderErrorIngesta(w, err)
		return
	}
	if h.OnScan != nil {
		h.OnScan(resultado.Host)
	}

	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(resultado); err != nil {
		slog.Error("ingerir escaneo: responder", "error", err)
	}
}

func responderErrorIngesta(w http.ResponseWriter, err error) {
	var grande *http.MaxBytesError
	if errors.As(err, &grande) {
		http.Error(w, "Cuerpo de la petición demasiado grande (máximo 8 MiB)",
			http.StatusRequestEntityTooLarge)
		return
	}
	switch {
	case errors.Is(err, ingest.ErrStale), errors.Is(err, ingest.ErrEtiquetaConflicto),
		errors.Is(err, ingest.ErrAgenteConflicto):
		http.Error(w, err.Error(), http.StatusConflict)
	case errors.Is(err, ingest.ErrContrato),
		errors.Is(err, ingest.ErrVersionDesconocida),
		errors.Is(err, ingest.ErrHostInvalido),
		errors.Is(err, ingest.ErrAgenteInvalido),
		errors.Is(err, ingest.ErrFechaAusente),
		errors.Is(err, ingest.ErrServicioInvalido),
		errors.Is(err, ingest.ErrOSInvalido),
		errors.Is(err, ingest.ErrHallazgoInvalido),
		errors.Is(err, ingest.ErrTriageInvalido):
		http.Error(w, err.Error(), http.StatusBadRequest)
	default:
		slog.Error("ingerir escaneo", "error", err)
		http.Error(w, "Error interno", http.StatusInternalServerError)
	}
}
