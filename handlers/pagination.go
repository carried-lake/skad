package handlers

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"
)

const (
	defaultLimit = 50
	maxLimit     = 200
)

type Paginated[T any] struct {
	Data       []T     `json:"data"`
	NextCursor *string `json:"next_cursor"`
}

type Cursor struct {
	Fecha *time.Time `json:"f"`
	ID    string     `json:"id"`
}

func encodeCursor(c Cursor) string {
	b, _ := json.Marshal(c)
	return base64.RawURLEncoding.EncodeToString(b)
}

func decodeCursor(s string) (*Cursor, error) {
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		return nil, errors.New("cursor inválido")
	}
	var c Cursor
	if err := json.Unmarshal(b, &c); err != nil {
		return nil, errors.New("cursor inválido")
	}
	if c.ID == "" {
		return nil, errors.New("cursor inválido")
	}
	return &c, nil
}

// condicionCursor devuelve la condición keyset para el orden
// "fecha DESC NULLS LAST, id DESC". Los argumentos usados se agregan a args.
//
// Con fecha en el cursor se incluyen además las filas con fecha NULL, porque
// NULLS LAST las ubica después de cualquier fecha. Sin fecha en el cursor solo
// quedan las filas NULL con id menor, que es donde terminó la página anterior.
func condicionCursor(colFecha, colID string, cursor *Cursor, args *[]any) string {
	if cursor == nil {
		return ""
	}
	if cursor.Fecha == nil {
		*args = append(*args, cursor.ID)
		return fmt.Sprintf("(%s IS NULL AND %s < $%d)", colFecha, colID, len(*args))
	}

	*args = append(*args, *cursor.Fecha, cursor.ID)
	f := len(*args) - 1
	id := len(*args)
	return fmt.Sprintf(
		"(%s IS NULL OR %s < $%d OR (%s = $%d AND %s < $%d))",
		colFecha, colFecha, f, colFecha, f, colID, id)
}

// siguienteCursor arma el cursor de la próxima página. Si la última fila no
// tiene fecha, el cursor se emite sin fecha para continuar por id entre las
// filas NULL.
func siguienteCursor(id string, fecha *time.Time) *string {
	c := Cursor{ID: id}
	if fecha != nil && !fecha.IsZero() {
		f := fecha.UTC()
		c.Fecha = &f
	}
	raw := encodeCursor(c)
	return &raw
}

func parseLimit(r *http.Request) int {
	v := strings.TrimSpace(r.URL.Query().Get("limit"))
	if v == "" {
		return defaultLimit
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < 1 {
		return defaultLimit
	}
	if n > maxLimit {
		return maxLimit
	}
	return n
}

func parseRango(r *http.Request) (desde, hasta *time.Time, err error) {
	desde, err = parseFechaParam(r.URL.Query().Get("desde"))
	if err != nil {
		return nil, nil, err
	}
	hasta, err = parseFechaParam(r.URL.Query().Get("hasta"))
	if err != nil {
		return nil, nil, err
	}
	return desde, hasta, nil
}

func parseFechaParam(s string) (*time.Time, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, nil
	}

	layouts := []string{
		time.RFC3339Nano,
		time.RFC3339,
		"2006-01-02",
	}
	for _, layout := range layouts {
		if t, err := time.Parse(layout, s); err == nil {
			t = t.UTC()
			return &t, nil
		}
	}
	return nil, errors.New("fecha inválida, usa YYYY-MM-DD o RFC3339")
}
