package handlers

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"sync"
	"time"

	"github.com/fabian/api-noticias-y-cves/internal/hackernews"
	"github.com/fabian/api-noticias-y-cves/internal/models"
	"github.com/jackc/pgx/v5/pgxpool"
	"golang.org/x/sync/errgroup"
)

// ErrSyncEnCurso indica que ya hay una sincronización del mismo tipo
// ejecutándose. Tanto el scheduler como los handlers la usan para no duplicar
// ingesta ni consumir rate limits.
var ErrSyncEnCurso = errors.New("sincronización en curso")

type newsSource interface {
	GetIDs(ctx context.Context, categoria string) ([]int, error)
	GetItem(ctx context.Context, id int) (*hackernews.Item, error)
}

type SyncHandler struct {
	Pool     *pgxpool.Pool
	Client   newsSource
	MaxItems int
	Workers  int

	mu sync.Mutex
}

type SyncResult struct {
	Sincronizadas int                        `json:"sincronizadas"`
	Fallidas      int                        `json:"fallidas"`
	Categorias    map[string]CategoriaResult `json:"categorias"`
	Errores       []string                   `json:"errores,omitempty"`
}

type CategoriaResult struct {
	Sincronizadas int `json:"sincronizadas"`
	Fallidas      int `json:"fallidas"`
}

const maxErroresReportados = 20

func (h *SyncHandler) Sync(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Método no permitido", http.StatusMethodNotAllowed)
		return
	}

	resultado, err := h.Run(r.Context())
	if errors.Is(err, ErrSyncEnCurso) {
		http.Error(w, "Ya hay una sincronización de noticias en curso", http.StatusConflict)
		return
	}
	if err != nil {
		slog.Error("sincronizar noticias", "error", err)
		http.Error(w, "Error interno", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(resultado)
}

func (h *SyncHandler) Run(ctx context.Context) (SyncResult, error) {
	if !h.mu.TryLock() {
		return SyncResult{}, ErrSyncEnCurso
	}
	defer h.mu.Unlock()

	if ctx == nil {
		ctx = context.Background()
	}

	workers := h.Workers
	if workers <= 0 {
		workers = 8
	}

	categorias := []string{"top", "new", "best"}
	resultado := SyncResult{Categorias: make(map[string]CategoriaResult, len(categorias))}

	var (
		mu        sync.Mutex
		totalSync int
		totalFall int
		errores   []string
	)

	g, gctx := errgroup.WithContext(ctx)
	g.SetLimit(workers)

	for _, categoria := range categorias {
		categoria := categoria
		g.Go(func() error {
			cat := h.syncCategoria(gctx, categoria)
			mu.Lock()
			resultado.Categorias[categoria] = CategoriaResult{
				Sincronizadas: cat.Sincronizadas,
				Fallidas:      cat.Fallidas,
			}
			totalSync += cat.Sincronizadas
			totalFall += cat.Fallidas
			for _, e := range cat.Errores {
				if len(errores) < maxErroresReportados {
					errores = append(errores, fmt.Sprintf("%s: %s", categoria, e))
				}
			}
			mu.Unlock()
			return nil
		})
	}

	if err := g.Wait(); err != nil {
		return resultado, err
	}

	resultado.Sincronizadas = totalSync
	resultado.Fallidas = totalFall
	resultado.Errores = errores

	return resultado, nil
}

type catResult struct {
	Sincronizadas int
	Fallidas      int
	Errores       []string
}

func (h *SyncHandler) syncCategoria(ctx context.Context, categoria string) catResult {
	res := catResult{}

	ids, err := h.Client.GetIDs(ctx, categoria)
	if err != nil {
		res.Errores = append(res.Errores, "obteniendo ids: "+err.Error())
		return res
	}

	if h.MaxItems > 0 && len(ids) > h.MaxItems {
		ids = ids[:h.MaxItems]
	}

	for _, id := range ids {
		item, err := h.Client.GetItem(ctx, id)
		if err != nil {
			res.Fallidas++
			res.Errores = append(res.Errores, fmt.Sprintf("item %d: %v", id, err))
			continue
		}
		if item.Type != "story" || item.Dead {
			continue
		}

		if err := h.upsert(ctx, mapper(item, categoria)); err != nil {
			res.Fallidas++
			res.Errores = append(res.Errores, fmt.Sprintf("item %d: %v", id, err))
			continue
		}
		res.Sincronizadas++
	}

	return res
}

func (h *SyncHandler) upsert(ctx context.Context, n models.Noticia) error {
	tx, err := h.Pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)

	_, err = tx.Exec(ctx,
		`INSERT INTO noticias_hn (hn_id, titulo, url, contenido, autor, puntuacion, fuente, fecha_publicacion)
		 VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
		 ON CONFLICT (hn_id) DO UPDATE SET
		     titulo = EXCLUDED.titulo,
		     url = EXCLUDED.url,
		     contenido = EXCLUDED.contenido,
		     autor = EXCLUDED.autor,
		     puntuacion = EXCLUDED.puntuacion,
		     fuente = EXCLUDED.fuente,
		     fecha_publicacion = EXCLUDED.fecha_publicacion`,
		n.HnID, n.Titulo, n.URL, n.Contenido,
		n.Autor, n.Puntuacion, n.Fuente, n.FechaPublicacion)
	if err != nil {
		return err
	}

	for _, categoria := range n.Categorias {
		if categoria == "" {
			continue
		}
		if _, err := tx.Exec(ctx,
			`INSERT INTO public.noticias_categorias (hn_id, categoria)
			 VALUES ($1, $2)
			 ON CONFLICT (hn_id, categoria) DO NOTHING`,
			n.HnID, categoria); err != nil {
			return err
		}
	}

	return tx.Commit(ctx)
}

func mapper(item *hackernews.Item, categoria string) models.Noticia {
	url := item.URL
	if url == "" {
		url = fmt.Sprintf("https://news.ycombinator.com/item?id=%d", item.ID)
	}

	fecha := time.Unix(item.Time, 0).UTC()

	return models.Noticia{
		HnID:             int64(item.ID),
		Titulo:           item.Title,
		URL:              url,
		Contenido:        item.Text,
		Autor:            item.By,
		Puntuacion:       item.Score,
		Fuente:           "Hacker News",
		FechaPublicacion: &fecha,
		Categorias:       []string{categoria},
	}
}
