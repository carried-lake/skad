package handlers

import (
	"net/http/httptest"
	"net/url"
	"testing"
	"time"
)

func TestCursorRoundTrip(t *testing.T) {
	fecha := time.Date(2024, 1, 2, 3, 4, 5, 0, time.UTC)
	c := Cursor{Fecha: &fecha, ID: "123e4567-e89b-12d3-a456-426614174000"}

	encoded := encodeCursor(c)
	decoded, err := decodeCursor(encoded)
	if err != nil {
		t.Fatalf("decodeCursor error: %v", err)
	}
	if decoded.ID != c.ID || decoded.Fecha == nil || !decoded.Fecha.Equal(fecha) {
		t.Fatalf("round trip incorrecto: %+v", decoded)
	}
}

func TestDecodeCursorInvalido(t *testing.T) {
	for _, in := range []string{"not-base64", "%%%", encodeCursor(Cursor{ID: ""})} {
		if _, err := decodeCursor(in); err == nil {
			t.Fatalf("esperado error para %q", in)
		}
	}
}

func TestParseLimit(t *testing.T) {
	cases := []struct {
		in   string
		want int
	}{
		{"", 50},
		{"0", 50},
		{"-5", 50},
		{"abc", 50},
		{"10", 10},
		{"500", 200},
	}
	for _, c := range cases {
		r := httptest.NewRequest("GET", "/?limit="+c.in, nil)
		if got := parseLimit(r); got != c.want {
			t.Fatalf("parseLimit(%q) = %d, want %d", c.in, got, c.want)
		}
	}
}

func TestParseRango(t *testing.T) {
	r := httptest.NewRequest("GET", "/?desde=2024-01-02&hasta=2024-03-04", nil)
	desde, hasta, err := parseRango(r)
	if err != nil {
		t.Fatalf("parseRango error: %v", err)
	}
	if desde == nil || hasta == nil {
		t.Fatalf("desde/hasta no deben ser nil")
	}
	if !desde.Equal(time.Date(2024, 1, 2, 0, 0, 0, 0, time.UTC)) {
		t.Fatalf("desde = %v", desde)
	}
	if !hasta.Equal(time.Date(2024, 3, 4, 0, 0, 0, 0, time.UTC)) {
		t.Fatalf("hasta = %v", hasta)
	}
}

func TestParseRangoInvalido(t *testing.T) {
	r := httptest.NewRequest("GET", "/?desde=2024/01/02", nil)
	if _, _, err := parseRango(r); err == nil {
		t.Fatalf("esperado error para fecha inválida")
	}
}

// TestParseRangoMismosFormatosQueBody fija la paridad entre el parseo del
// query (?desde/?hasta) y el del body de POST /api/cves.
func TestParseRangoMismosFormatosQueBody(t *testing.T) {
	formatos := []string{
		"2024-01-02T15:04:05.123456789Z",
		"2024-01-02T15:04:05Z",
		"2024-01-02",
		"2024-01-02T15:04:05",
		"2024-01-02 15:04:05",
	}

	for _, formato := range formatos {
		t.Run(formato, func(t *testing.T) {
			r := httptest.NewRequest("GET", "/?desde="+url.QueryEscape(formato), nil)
			desde, hasta, err := parseRango(r)
			if err != nil {
				t.Fatalf("parseRango(%q): %v", formato, err)
			}
			if desde == nil || hasta != nil {
				t.Fatalf("desde/hasta = %v/%v", desde, hasta)
			}

			esperado, err := parseFecha(formato)
			if err != nil {
				t.Fatalf("parseFecha(%q): %v", formato, err)
			}
			if !desde.Equal(esperado) {
				t.Fatalf("desde = %v, body = %v", desde, esperado)
			}
		})
	}
}

func TestCondicionCursorNil(t *testing.T) {
	var args []any
	if got := condicionCursor("fecha_publicacion", "id", nil, &args); got != "" {
		t.Fatalf("condición = %q, esperado vacío", got)
	}
	if len(args) != 0 {
		t.Fatalf("args = %v, esperado vacío", args)
	}
}

func TestCondicionCursorConFecha(t *testing.T) {
	fecha := time.Date(2024, 3, 3, 0, 0, 0, 0, time.UTC)
	var args []any

	got := condicionCursor("fecha_publicacion", "id", &Cursor{Fecha: &fecha, ID: "id-2"}, &args)

	want := "(fecha_publicacion IS NULL OR fecha_publicacion < $1 OR (fecha_publicacion = $1 AND id < $2))"
	if got != want {
		t.Fatalf("condición = %q, esperado %q", got, want)
	}
	if len(args) != 2 || !args[0].(time.Time).Equal(fecha) || args[1] != "id-2" {
		t.Fatalf("args = %v", args)
	}
}

func TestCondicionCursorSinFecha(t *testing.T) {
	var args []any

	got := condicionCursor("fecha_publicacion", "id", &Cursor{ID: "id-9"}, &args)

	want := "(fecha_publicacion IS NULL AND id < $1)"
	if got != want {
		t.Fatalf("condición = %q, esperado %q", got, want)
	}
	if len(args) != 1 || args[0] != "id-9" {
		t.Fatalf("args = %v", args)
	}
}

func TestSiguienteCursorConFecha(t *testing.T) {
	fecha := time.Date(2024, 3, 3, 1, 2, 3, 0, time.UTC)

	raw := siguienteCursor("id-1", &fecha)
	if raw == nil {
		t.Fatal("cursor inesperadamente nil")
	}
	c, err := decodeCursor(*raw)
	if err != nil {
		t.Fatalf("decodeCursor: %v", err)
	}
	if c.Fecha == nil || !c.Fecha.Equal(fecha) || c.ID != "id-1" {
		t.Fatalf("cursor = %+v", c)
	}
}

func TestSiguienteCursorSinFecha(t *testing.T) {
	raw := siguienteCursor("id-nula", nil)
	if raw == nil {
		t.Fatal("cursor inesperadamente nil")
	}
	c, err := decodeCursor(*raw)
	if err != nil {
		t.Fatalf("decodeCursor: %v", err)
	}
	if c.Fecha != nil {
		t.Fatalf("Fecha = %v, esperado nil", c.Fecha)
	}
	if c.ID != "id-nula" {
		t.Fatalf("ID = %q", c.ID)
	}
}

// filaPrueba replica una fila de la API para probar el recorrido por cursor
// contra el orden "fecha DESC NULLS LAST, id DESC".
type filaPrueba struct {
	ID    string
	Fecha *time.Time
}

// despuesDeCursor replica la semántica de la condición keyset generada por
// condicionCursor. Sirve como referencia del recorrido esperado.
func despuesDeCursor(f filaPrueba, c *Cursor) bool {
	if c == nil {
		return true
	}
	if c.Fecha == nil {
		return f.Fecha == nil && f.ID < c.ID
	}
	if f.Fecha == nil {
		return true
	}
	if f.Fecha.Before(*c.Fecha) {
		return true
	}
	return f.Fecha.Equal(*c.Fecha) && f.ID < c.ID
}

func TestPaginacionRecorreFechasNulasUnaVez(t *testing.T) {
	d := func(dia int) *time.Time {
		f := time.Date(2024, 3, dia, 0, 0, 0, 0, time.UTC)
		return &f
	}
	// Ya vienen ordenadas como la consulta: fecha DESC NULLS LAST, id DESC.
	filas := []filaPrueba{
		{ID: "d3", Fecha: d(3)},
		{ID: "d2", Fecha: d(2)},
		{ID: "d1", Fecha: d(1)},
		{ID: "n3", Fecha: nil},
		{ID: "n2", Fecha: nil},
		{ID: "n1", Fecha: nil},
	}

	const limit = 2
	var (
		cursor  *Cursor
		vistas  []string
		paginas [][]string
	)

	for intento := 0; intento < 10; intento++ {
		var coinciden []filaPrueba
		for _, f := range filas {
			if despuesDeCursor(f, cursor) {
				coinciden = append(coinciden, f)
			}
		}
		if len(coinciden) == 0 {
			break
		}

		hayMas := len(coinciden) > limit
		pagina := coinciden[:min(limit, len(coinciden))]

		ids := make([]string, 0, len(pagina))
		for _, f := range pagina {
			ids = append(ids, f.ID)
			vistas = append(vistas, f.ID)
		}
		paginas = append(paginas, ids)

		if !hayMas {
			break
		}

		ultima := pagina[len(pagina)-1]
		raw := siguienteCursor(ultima.ID, ultima.Fecha)
		var err error
		cursor, err = decodeCursor(*raw)
		if err != nil {
			t.Fatalf("decodeCursor: %v", err)
		}
	}

	want := []string{"d3", "d2", "d1", "n3", "n2", "n1"}
	if len(vistas) != len(want) {
		t.Fatalf("vistas = %v (paginas %v), esperado %v", vistas, paginas, want)
	}
	for i := range want {
		if vistas[i] != want[i] {
			t.Fatalf("vistas = %v (paginas %v), esperado %v", vistas, paginas, want)
		}
	}
}
