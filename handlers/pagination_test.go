package handlers

import (
	"net/http/httptest"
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
