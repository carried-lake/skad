package handlers

import (
	"errors"
	"strings"
	"time"
)

// layoutsFecha son los formatos aceptados tanto en el body de POST /api/cves
// como en los parámetros ?desde y ?hasta de los listados.
var layoutsFecha = []string{
	time.RFC3339Nano,
	time.RFC3339,
	"2006-01-02",
	"2006-01-02T15:04:05",
	"2006-01-02 15:04:05",
}

// parseFecha interpreta una fecha y la devuelve en UTC. Una cadena vacía
// devuelve time.Time{} sin error; el llamador decide si eso es un valor nulo.
func parseFecha(s string) (time.Time, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return time.Time{}, nil
	}

	for _, layout := range layoutsFecha {
		if t, err := time.Parse(layout, s); err == nil {
			return t.UTC(), nil
		}
	}
	return time.Time{}, errors.New("formato no reconocido, usa YYYY-MM-DD o RFC3339")
}

// parseFechaParam convierte un parámetro de query en puntero, donde vacío es
// nil. Comparte los mismos formatos que el body para que ambos endpoints
// acepten exactamente lo mismo.
func parseFechaParam(s string) (*time.Time, error) {
	t, err := parseFecha(s)
	if err != nil {
		return nil, err
	}
	if t.IsZero() {
		return nil, nil
	}
	return &t, nil
}
