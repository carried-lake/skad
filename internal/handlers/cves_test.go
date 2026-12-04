package handlers

import (
	"testing"
	"time"
)

func TestParseFecha(t *testing.T) {
	cases := []struct {
		name    string
		in      string
		wantErr bool
		want    time.Time
	}{
		{"vacio", "", false, time.Time{}},
		{"solo fecha", "2024-01-02", false, time.Date(2024, 1, 2, 0, 0, 0, 0, time.UTC)},
		{"rfc3339", "2024-01-02T15:04:05Z", false, time.Date(2024, 1, 2, 15, 4, 5, 0, time.UTC)},
		{"con offset", "2024-01-02T15:04:05+02:00", false, time.Date(2024, 1, 2, 13, 4, 5, 0, time.UTC)},
		{"sin zona", "2024-01-02T15:04:05", false, time.Date(2024, 1, 2, 15, 4, 5, 0, time.UTC)},
		{"espacio", "2024-01-02 15:04:05", false, time.Date(2024, 1, 2, 15, 4, 5, 0, time.UTC)},
		{"invalida", "02/01/2024", true, time.Time{}},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, err := parseFecha(c.in)
			if c.wantErr {
				if err == nil {
					t.Fatalf("esperado error, obtenido %v", got)
				}
				return
			}
			if err != nil {
				t.Fatalf("error inesperado: %v", err)
			}
			if !got.Equal(c.want) {
				t.Fatalf("got %v, want %v", got, c.want)
			}
		})
	}
}
