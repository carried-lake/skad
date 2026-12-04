package models

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgtype"
)

// La columna fecha_publicacion es nullable: el campo debe poder quedar en nil
// y serializarse como null, no como una fecha cero.
func TestCVEFechaPublicacionNulaJSON(t *testing.T) {
	c := CVE{CveID: "CVE-2024-0001", CreadoEn: time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC)}

	b, err := json.Marshal(c)
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}
	var got map[string]any
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatalf("json.Unmarshal: %v", err)
	}
	if v, ok := got["fecha_publicacion"]; !ok || v != nil {
		t.Fatalf("fecha_publicacion = %v (presente=%v), esperado null", v, ok)
	}
}

func TestNoticiaFechaPublicacionNulaJSON(t *testing.T) {
	n := Noticia{HnID: 1, Titulo: "t", CreadoEn: time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC)}

	b, err := json.Marshal(n)
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}
	var got map[string]any
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatalf("json.Unmarshal: %v", err)
	}
	if v, ok := got["fecha_publicacion"]; !ok || v != nil {
		t.Fatalf("fecha_publicacion = %v (presente=%v), esperado null", v, ok)
	}
}

// pgx escanea NULL de timestamptz en un campo *time.Time dejándolo en nil.
func TestFechaPublicacionAceptaNULLDePostgres(t *testing.T) {
	m := pgtype.NewMap()
	ahora := time.Now()
	fecha := &ahora

	if err := m.Scan(pgtype.TimestamptzOID, pgtype.BinaryFormatCode, nil, &fecha); err != nil {
		t.Fatalf("scan de NULL: %v", err)
	}
	if fecha != nil {
		t.Fatalf("fecha = %v, esperado nil", fecha)
	}
}
