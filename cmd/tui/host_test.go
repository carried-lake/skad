package main

import (
	"errors"
	"strings"
	"testing"
)

func TestResolveHost(t *testing.T) {
	cases := []struct {
		name     string
		raw      string
		hostname func() (string, error)
		want     string
		wantErr  string
	}{
		{
			name:     "vacío usa hostname",
			hostname: func() (string, error) { return "ci-web-01", nil },
			want:     "ci-web-01",
		},
		{
			name:     "override recorta espacios",
			raw:      "  ci-db-01  ",
			hostname: func() (string, error) { return "ignorado", nil },
			want:     "ci-db-01",
		},
		{
			name:     "override permite mayúsculas y puntos",
			raw:      "CI-WEB-01.local",
			hostname: func() (string, error) { return "", nil },
			want:     "CI-WEB-01.local",
		},
		{
			name:     "host inválido con barra",
			raw:      "ci/web",
			hostname: func() (string, error) { return "", nil },
			wantErr:  "host",
		},
		{
			name:     "host inválido con espacio",
			raw:      "ci web",
			hostname: func() (string, error) { return "", nil },
			wantErr:  "host",
		},
		{
			name:     "host demasiado largo",
			raw:      strings.Repeat("a", 254),
			hostname: func() (string, error) { return "", nil },
			wantErr:  "host",
		},
		{
			name:     "hostname del sistema falla",
			hostname: func() (string, error) { return "", errors.New("sin hostname") },
			wantErr:  "host",
		},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, err := resolveScanHost(c.raw, c.hostname)
			if c.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), c.wantErr) {
					t.Fatalf("err = %v, quiero que nombre %q", err, c.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("error inesperado: %v", err)
			}
			if got != c.want {
				t.Fatalf("host = %q, quiero %q", got, c.want)
			}
		})
	}
}
