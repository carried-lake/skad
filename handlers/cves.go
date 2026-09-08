package handlers

import (
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/fabian/api-noticias-y-cves/models"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

type CVEsHandler struct {
	Pool *pgxpool.Pool
}

func (h *CVEsHandler) Listar(w http.ResponseWriter, r *http.Request) {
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

	severidad := strings.TrimSpace(r.URL.Query().Get("severidad"))
	producto := strings.TrimSpace(r.URL.Query().Get("producto"))

	where := []string{"1 = 1"}
	args := []any{}

	if severidad != "" {
		args = append(args, severidad)
		where = append(where, fmt.Sprintf("severidad = $%d", len(args)))
	}
	if producto != "" {
		args = append(args, producto)
		where = append(where, fmt.Sprintf("producto = $%d", len(args)))
	}
	if desde != nil {
		args = append(args, *desde)
		where = append(where, fmt.Sprintf("fecha_publicacion >= $%d", len(args)))
	}
	if hasta != nil {
		args = append(args, *hasta)
		where = append(where, fmt.Sprintf("fecha_publicacion <= $%d", len(args)))
	}
	if cursor != nil && cursor.Fecha != nil {
		args = append(args, *cursor.Fecha, cursor.ID)
		f := len(args) - 1
		id := len(args)
		where = append(where, fmt.Sprintf(
			"(fecha_publicacion IS NOT NULL AND (fecha_publicacion < $%d OR (fecha_publicacion = $%d AND id < $%d)))",
			f, f, id))
	} else if cursor != nil {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(Paginated[models.CVE]{Data: []models.CVE{}})
		return
	}

	args = append(args, limit+1)
	query := fmt.Sprintf(`
		SELECT id, cve_id, descripcion, severidad, producto, fecha_publicacion, creado_en
		FROM cves
		WHERE %s
		ORDER BY fecha_publicacion DESC NULLS LAST, id DESC
		LIMIT $%d`, strings.Join(where, " AND "), len(args))

	rows, err := h.Pool.Query(r.Context(), query, args...)
	if err != nil {
		slog.Error("listar cves: consulta", "error", err)
		http.Error(w, "Error interno", http.StatusInternalServerError)
		return
	}
	defer rows.Close()

	cves, err := pgx.CollectRows(rows, pgx.RowToStructByNameLax[models.CVE])
	if err != nil {
		slog.Error("listar cves: lectura de filas", "error", err)
		http.Error(w, "Error interno", http.StatusInternalServerError)
		return
	}

	if cves == nil {
		cves = []models.CVE{}
	}

	resp := Paginated[models.CVE]{Data: cves}
	if len(cves) == limit+1 {
		resp.Data = cves[:limit]
		last := cves[limit-1]
		if !last.FechaPublicacion.IsZero() {
			fecha := last.FechaPublicacion
			next := encodeCursor(Cursor{Fecha: &fecha, ID: last.ID})
			resp.NextCursor = &next
		}
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(resp)
}

func (h *CVEsHandler) Crear(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Método no permitido", http.StatusMethodNotAllowed)
		return
	}

	var body struct {
		CveID            string `json:"cve_id"`
		Descripcion      string `json:"descripcion"`
		Severidad        string `json:"severidad"`
		Producto         string `json:"producto"`
		FechaPublicacion string `json:"fecha_publicacion"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		http.Error(w, "JSON inválido", http.StatusBadRequest)
		return
	}

	cveID := strings.ToLower(strings.TrimSpace(body.CveID))
	if cveID == "" {
		http.Error(w, "cve_id es obligatorio", http.StatusBadRequest)
		return
	}

	fecha, err := parseFecha(body.FechaPublicacion)
	if err != nil {
		http.Error(w, "fecha_publicacion inválida: "+err.Error(), http.StatusBadRequest)
		return
	}

	var creado models.CVE
	err = h.Pool.QueryRow(r.Context(),
		`INSERT INTO cves (cve_id, descripcion, severidad, producto, fecha_publicacion)
		 VALUES ($1, $2, $3, $4, $5)
		 ON CONFLICT (cve_id) DO NOTHING
		 RETURNING id, cve_id, descripcion, severidad, producto, fecha_publicacion, creado_en`,
		cveID, body.Descripcion, body.Severidad, body.Producto, nullableFecha(fecha),
	).Scan(&creado.ID, &creado.CveID, &creado.Descripcion, &creado.Severidad,
		&creado.Producto, &creado.FechaPublicacion, &creado.CreadoEn)
	if errors.Is(err, pgx.ErrNoRows) {
		http.Error(w, "El CVE ya existe", http.StatusConflict)
		return
	}
	if err != nil {
		slog.Error("crear cve: insertar", "error", err)
		http.Error(w, "Error interno", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	json.NewEncoder(w).Encode(creado)
}

func parseFecha(s string) (time.Time, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return time.Time{}, nil
	}

	layouts := []string{
		time.RFC3339Nano,
		time.RFC3339,
		"2006-01-02",
		"2006-01-02T15:04:05",
		"2006-01-02 15:04:05",
	}
	for _, layout := range layouts {
		if t, err := time.Parse(layout, s); err == nil {
			return t.UTC(), nil
		}
	}
	return time.Time{}, errors.New("formato no reconocido, usa YYYY-MM-DD o RFC3339")
}

func nullableFecha(fecha time.Time) any {
	if fecha.IsZero() {
		return nil
	}
	return fecha
}
