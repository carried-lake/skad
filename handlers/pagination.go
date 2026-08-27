package handlers

import (
	"encoding/base64"
	"encoding/json"
	"errors"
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
