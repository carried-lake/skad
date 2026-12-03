package handlers

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/fabian/api-noticias-y-cves/nvd"
	"github.com/jackc/pgx/v5"
)

// cveSyncDB es el subconjunto del pool que necesita el sync de CVEs. Permite
// inyectar un doble en los tests sin exigir una base real.
type cveSyncDB interface {
	Begin(ctx context.Context) (pgx.Tx, error)
}

// cveSource es el subconjunto del cliente NVD que usa el sync.
type cveSource interface {
	GetRecent(ctx context.Context, since time.Time, maxResults int) ([]nvd.CVE, error)
}

type CVESyncHandler struct {
	Pool   cveSyncDB
	Client cveSource
	Days   int

	mu sync.Mutex
}

func (h *CVESyncHandler) Sync(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Método no permitido", http.StatusMethodNotAllowed)
		return
	}

	sincronizados, err := h.Run(r.Context())
	if errors.Is(err, ErrSyncEnCurso) {
		http.Error(w, "Ya hay una sincronización de CVEs en curso", http.StatusConflict)
		return
	}
	if err != nil {
		slog.Error("sincronizar cves", "error", err)
		http.Error(w, "Error interno", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]int{"sincronizados": sincronizados})
}

func (h *CVESyncHandler) Run(ctx context.Context) (int, error) {
	if !h.mu.TryLock() {
		return 0, ErrSyncEnCurso
	}
	defer h.mu.Unlock()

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

	return h.persist(ctx, cves)
}

// persist guarda los CVEs por lotes. Cada lote es atómico: si una fila falla,
// se revierte el lote completo y no se cuenta ninguna como sincronizada. Ante
// el primer lote fallido se detiene el sync para no seguir golpeando la base
// con un error que probablemente sea sistémico.
func (h *CVESyncHandler) persist(ctx context.Context, cves []nvd.CVE) (int, error) {
	const batchSize = 500

	sincronizados := 0
	for start := 0; start < len(cves); start += batchSize {
		end := start + batchSize
		if end > len(cves) {
			end = len(cves)
		}

		persistidos, err := h.persistBatch(ctx, cves[start:end])
		sincronizados += persistidos
		if err != nil {
			return sincronizados, err
		}
	}

	return sincronizados, nil
}

func (h *CVESyncHandler) persistBatch(ctx context.Context, cves []nvd.CVE) (int, error) {
	batch := &pgx.Batch{}
	ids := make([]string, 0, len(cves))
	for _, cve := range cves {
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
			strings.ToLower(cve.ID), cve.Description, normalizarSeveridad(cve.Severity), cve.Product, cve.Published)
		ids = append(ids, cve.ID)
	}

	if len(ids) == 0 {
		return 0, nil
	}

	tx, err := h.Pool.Begin(ctx)
	if err != nil {
		return 0, fmt.Errorf("iniciar transacción: %w", err)
	}
	defer tx.Rollback(ctx)

	sincronizados := 0
	var batchErr error
	results := tx.SendBatch(ctx, batch)
	for i := 0; i < len(ids); i++ {
		if _, err := results.Exec(); err != nil {
			slog.Error("sincronizar cves: upsert", "cve_id", ids[i], "error", err)
			batchErr = fmt.Errorf("upsert %s: %w", ids[i], err)
			break
		}
		sincronizados++
	}
	if err := results.Close(); err != nil && batchErr == nil {
		batchErr = fmt.Errorf("cerrar batch: %w", err)
	}
	if batchErr != nil {
		return 0, batchErr
	}

	if err := tx.Commit(ctx); err != nil {
		return 0, fmt.Errorf("confirmar lote: %w", err)
	}
	return sincronizados, nil
}
