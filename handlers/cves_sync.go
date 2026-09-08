package handlers

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/fabian/api-noticias-y-cves/nvd"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

type CVESyncHandler struct {
	Pool   *pgxpool.Pool
	Client *nvd.Client
	Days   int
}

func (h *CVESyncHandler) Sync(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Método no permitido", http.StatusMethodNotAllowed)
		return
	}

	sincronizados, err := h.Run(r.Context())
	if err != nil {
		slog.Error("sincronizar cves", "error", err)
		http.Error(w, "Error interno", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]int{"sincronizados": sincronizados})
}

func (h *CVESyncHandler) Run(ctx context.Context) (int, error) {
	if ctx == nil {
		ctx = context.Background()
	}

	days := h.Days
	if days <= 0 {
		days = 7
	}
	since := time.Now().UTC().AddDate(0, 0, -days)

	cves, err := h.Client.GetRecent(ctx, since, 0)
	if err != nil {
		return 0, err
	}

	return h.persist(ctx, cves), nil
}

func (h *CVESyncHandler) persist(ctx context.Context, cves []nvd.CVE) int {
	const batchSize = 500

	sincronizados := 0
	for start := 0; start < len(cves); start += batchSize {
		end := start + batchSize
		if end > len(cves) {
			end = len(cves)
		}

		batch := &pgx.Batch{}
		queued := 0
		for _, cve := range cves[start:end] {
			if cve.ID == "" {
				continue
			}
			batch.Queue(
				`INSERT INTO cves (cve_id, descripcion, severidad, producto, fecha_publicacion)
				 VALUES ($1, $2, $3, $4, $5)
				 ON CONFLICT (cve_id) DO UPDATE SET
				     descripcion = EXCLUDED.descripcion,
				     severidad = EXCLUDED.severidad,
				     producto = EXCLUDED.producto,
				     fecha_publicacion = EXCLUDED.fecha_publicacion`,
				strings.ToLower(cve.ID), cve.Description, cve.Severity, cve.Product, cve.Published)
			queued++
		}

		if queued == 0 {
			continue
		}

		results := h.Pool.SendBatch(ctx, batch)
		for i := 0; i < queued; i++ {
			if _, err := results.Exec(); err == nil {
				sincronizados++
			}
		}
		results.Close()
	}

	return sincronizados
}
