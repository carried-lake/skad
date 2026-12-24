package handlers

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/fabian/skad/internal/models"
	"github.com/fabian/skad/internal/voz"
	"github.com/jackc/pgx/v5"
)

type noticiasDB interface {
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
	Begin(ctx context.Context) (pgx.Tx, error)
}

type NoticiasHandler struct {
	Pool           noticiasDB
	HostStaleAfter time.Duration
	Now            func() time.Time
}

type noticiaConVoz struct {
	models.Noticia
	Voz []voz.Interpretacion `json:"voz"`
}

var cveIDPattern = regexp.MustCompile(`(?i)\bCVE-[0-9]{4}-[0-9]{4,}\b`)

func extraerCVEs(titulo, url string) []string {
	seen := make(map[string]bool)
	out := make([]string, 0)
	for _, text := range []string{titulo, url} {
		for _, match := range cveIDPattern.FindAllString(text, -1) {
			id := strings.ToUpper(match)
			if seen[id] {
				continue
			}
			seen[id] = true
			out = append(out, id)
		}
	}
	return out
}

var clavesServidor = []voz.Clave{
	voz.ClaveExpuesto, voz.ClaveActualizacion, voz.ClaveKEV, voz.ClaveEPSS, voz.ClaveMencionHN,
}

func (h *NoticiasHandler) Listar(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Método no permitido", http.StatusMethodNotAllowed)
		return
	}

	limit := parseLimit(r)
	desde, hasta, err := parseRango(r)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	var cursor *Cursor
	if raw := strings.TrimSpace(r.URL.Query().Get("cursor")); raw != "" {
		cursor, err = decodeCursor(raw)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
	}

	tipo := strings.TrimSpace(r.URL.Query().Get("tipo"))
	fuente := strings.TrimSpace(r.URL.Query().Get("fuente"))

	where := []string{"1 = 1"}
	args := []any{}

	if tipo != "" {
		args = append(args, tipo)
		where = append(where, fmt.Sprintf(
			"n.hn_id IN (SELECT hn_id FROM public.noticias_categorias WHERE categoria = $%d)", len(args)))
	}
	if fuente != "" {
		args = append(args, fuente)
		where = append(where, fmt.Sprintf("n.fuente = $%d", len(args)))
	}
	if desde != nil {
		args = append(args, *desde)
		where = append(where, fmt.Sprintf("n.fecha_publicacion >= $%d", len(args)))
	}
	if hasta != nil {
		args = append(args, *hasta)
		where = append(where, fmt.Sprintf("n.fecha_publicacion <= $%d", len(args)))
	}
	if cond := condicionCursor("n.fecha_publicacion", "n.id", cursor, &args); cond != "" {
		where = append(where, cond)
	}

	args = append(args, limit+1)
	// La subquery correlacionada agrega categorías solo para las filas que
	// entran en el LIMIT. Con GROUP BY, Postgres debía agrupar y ordenar las
	// 20k filas antes de recortar, y el índice de cursor no podía evitar el
	// Sort.
	query := fmt.Sprintf(`
		SELECT n.id, n.hn_id, n.titulo, n.url, n.contenido, n.autor, n.puntuacion, n.fuente,
		       n.fecha_publicacion, n.creado_en,
		       COALESCE((
		           SELECT array_agg(c.categoria ORDER BY c.categoria)
		           FROM public.noticias_categorias c
		           WHERE c.hn_id = n.hn_id
		       ), '{}') AS categorias
		FROM noticias_hn n
		WHERE %s
		ORDER BY n.fecha_publicacion DESC NULLS LAST, n.id DESC
		LIMIT $%d`, strings.Join(where, " AND "), len(args))

	rows, err := h.Pool.Query(r.Context(), query, args...)
	if err != nil {
		slog.Error("listar noticias: consulta", "error", err)
		http.Error(w, "Error interno", http.StatusInternalServerError)
		return
	}
	defer rows.Close()

	noticias, err := pgx.CollectRows(rows, pgx.RowToStructByNameLax[models.Noticia])
	if err != nil {
		slog.Error("listar noticias: lectura de filas", "error", err)
		http.Error(w, "Error interno", http.StatusInternalServerError)
		return
	}

	if noticias == nil {
		noticias = []models.Noticia{}
	}

	pagina := noticias
	var cursorSiguiente *string
	if len(noticias) == limit+1 {
		pagina = noticias[:limit]
		last := noticias[limit-1]
		cursorSiguiente = siguienteCursor(last.ID, last.FechaPublicacion)
	}

	voces, err := h.vocesPagina(r.Context(), pagina)
	if err != nil {
		slog.Error("listar noticias: voz", "error", err)
		http.Error(w, "Error interno", http.StatusInternalServerError)
		return
	}
	data := make([]noticiaConVoz, 0, len(pagina))
	for i, noticia := range pagina {
		notaVoz := []voz.Interpretacion{}
		if voces != nil {
			notaVoz = voces[i]
		}
		if notaVoz == nil {
			notaVoz = []voz.Interpretacion{}
		}
		data = append(data, noticiaConVoz{
			Noticia: noticia,
			Voz:     notaVoz,
		})
	}
	resp := Paginated[noticiaConVoz]{Data: data, NextCursor: cursorSiguiente}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(resp)
}

func (h *NoticiasHandler) Crear(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Método no permitido", http.StatusMethodNotAllowed)
		return
	}

	var noticia models.Noticia
	if !decodificarJSON(w, r, &noticia) {
		return
	}

	if noticia.HnID <= 0 {
		http.Error(w, "hn_id es obligatorio", http.StatusBadRequest)
		return
	}
	if strings.TrimSpace(noticia.Titulo) == "" {
		http.Error(w, "titulo es obligatorio", http.StatusBadRequest)
		return
	}

	tx, err := h.Pool.Begin(r.Context())
	if err != nil {
		slog.Error("crear noticia: iniciar transacción", "error", err)
		http.Error(w, "Error interno", http.StatusInternalServerError)
		return
	}
	defer tx.Rollback(r.Context())

	var creada models.Noticia
	err = tx.QueryRow(r.Context(),
		`INSERT INTO noticias_hn (hn_id, titulo, url, contenido, autor, puntuacion, fuente, fecha_publicacion)
		 VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
		 ON CONFLICT (hn_id) DO NOTHING
		 RETURNING id, hn_id, titulo, url, contenido, autor, puntuacion, fuente, fecha_publicacion, creado_en`,
		noticia.HnID, noticia.Titulo, noticia.URL, noticia.Contenido,
		noticia.Autor, noticia.Puntuacion, noticia.Fuente, noticia.FechaPublicacion,
	).Scan(&creada.ID, &creada.HnID, &creada.Titulo, &creada.URL, &creada.Contenido,
		&creada.Autor, &creada.Puntuacion, &creada.Fuente, &creada.FechaPublicacion, &creada.CreadoEn)
	if errors.Is(err, pgx.ErrNoRows) {
		http.Error(w, "La noticia ya existe", http.StatusConflict)
		return
	}
	if err != nil {
		slog.Error("crear noticia: insertar", "error", err)
		http.Error(w, "Error interno", http.StatusInternalServerError)
		return
	}

	for _, categoria := range noticia.Categorias {
		if categoria == "" {
			continue
		}
		if _, err := tx.Exec(r.Context(),
			`INSERT INTO public.noticias_categorias (hn_id, categoria)
			 VALUES ($1, $2)
			 ON CONFLICT (hn_id, categoria) DO NOTHING`,
			noticia.HnID, categoria); err != nil {
			slog.Error("crear noticia: guardar categorías", "error", err)
			http.Error(w, "Error interno", http.StatusInternalServerError)
			return
		}
	}

	if err := tx.Commit(r.Context()); err != nil {
		slog.Error("crear noticia: commit", "error", err)
		http.Error(w, "Error interno", http.StatusInternalServerError)
		return
	}

	creada.Categorias = noticia.Categorias

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	json.NewEncoder(w).Encode(creada)
}
