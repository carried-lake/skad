package handlers

import (
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"

	"github.com/fabian/api-noticias-y-cves/models"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

type NoticiasHandler struct {
	Pool *pgxpool.Pool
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
	if cursor != nil && cursor.Fecha != nil {
		args = append(args, *cursor.Fecha, cursor.ID)
		f := len(args) - 1
		id := len(args)
		where = append(where, fmt.Sprintf(
			"(n.fecha_publicacion IS NOT NULL AND (n.fecha_publicacion < $%d OR (n.fecha_publicacion = $%d AND n.id < $%d)))",
			f, f, id))
	} else if cursor != nil {
		// Cursor sin fecha: fin de la paginación (filas NULL ya devueltas).
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(Paginated[models.Noticia]{Data: []models.Noticia{}})
		return
	}

	args = append(args, limit+1)
	query := fmt.Sprintf(`
		SELECT n.id, n.hn_id, n.titulo, n.url, n.contenido, n.autor, n.puntuacion, n.fuente,
		       n.fecha_publicacion, n.creado_en,
		       COALESCE(array_agg(c.categoria ORDER BY c.categoria) FILTER (WHERE c.categoria IS NOT NULL), '{}') AS categorias
		FROM noticias_hn n
		LEFT JOIN public.noticias_categorias c ON c.hn_id = n.hn_id
		WHERE %s
		GROUP BY n.id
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

	resp := Paginated[models.Noticia]{Data: noticias}
	if len(noticias) == limit+1 {
		resp.Data = noticias[:limit]
		last := noticias[limit-1]
		if !last.FechaPublicacion.IsZero() {
			fecha := last.FechaPublicacion
			next := encodeCursor(Cursor{Fecha: &fecha, ID: last.ID})
			resp.NextCursor = &next
		}
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(resp)
}

func (h *NoticiasHandler) Crear(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Método no permitido", http.StatusMethodNotAllowed)
		return
	}

	var noticia models.Noticia
	if err := json.NewDecoder(r.Body).Decode(&noticia); err != nil {
		http.Error(w, "JSON inválido", http.StatusBadRequest)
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

	var fecha any
	if !noticia.FechaPublicacion.IsZero() {
		fecha = noticia.FechaPublicacion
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
		noticia.Autor, noticia.Puntuacion, noticia.Fuente, fecha,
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
