package ingest

import (
	"errors"
	"strings"
	"testing"
	"time"
)

func TestDecodeValido(t *testing.T) {
	payload, err := Decode(strings.NewReader(`{
		"contract_version": 1,
		"host": "  CI-WEB-01 ",
		"scanned_at": "2026-12-06T18:00:00Z",
		"services": [
			{"name": "Apache2", "version": "2.4.66", "cpe": {"vendor": "Apache", "product": "HTTP_Server"}},
			{"name": "sin-cpe"}
		],
		"sources": [{"name": "trivy", "updated_at": "2026-12-06T17:00:00Z"}]
	}`))
	if err != nil {
		t.Fatalf("Decode: %v", err)
	}

	if payload.ContractVersion != ContractVersion {
		t.Fatalf("versión = %d", payload.ContractVersion)
	}
	if payload.Host != "ci-web-01" {
		t.Fatalf("host = %q, quiero normalizado a minúsculas", payload.Host)
	}
	if !payload.ScannedAt.Equal(time.Date(2026, 12, 6, 18, 0, 0, 0, time.UTC)) ||
		payload.ScannedAt.Location() != time.UTC {
		t.Fatalf("scanned_at = %v", payload.ScannedAt)
	}
	if len(payload.Services) != 2 || len(payload.Sources) != 1 {
		t.Fatalf("services/sources = %d/%d", len(payload.Services), len(payload.Sources))
	}
	apache := payload.Services[0]
	if apache.Name != "apache2" {
		t.Fatalf("nombre = %q, quiero normalizado", apache.Name)
	}
	if apache.CPE == nil || apache.CPE.Vendor != "apache" || apache.CPE.Product != "http_server" {
		t.Fatalf("cpe = %+v", apache.CPE)
	}
	if payload.Services[1].CPE != nil {
		t.Fatalf("sin-cpe = %+v", payload.Services[1].CPE)
	}
}

func TestDecodeVersionDesconocida(t *testing.T) {
	_, err := Decode(strings.NewReader(`{
		"contract_version": 99,
		"host": "ci-web-01",
		"scanned_at": "2026-12-06T18:00:00Z",
		"services": []
	}`))
	if !errors.Is(err, ErrVersionDesconocida) || !strings.Contains(err.Error(), "99") {
		t.Fatalf("err = %v, quiero ErrVersionDesconocida nombrando 99", err)
	}
}

func TestDecodeHostInvalido(t *testing.T) {
	for _, host := range []string{"", "ci/web", "ci web", strings.Repeat("a", 254)} {
		_, err := Decode(strings.NewReader(`{
			"contract_version": 1,
			"host": "` + host + `",
			"scanned_at": "2026-12-06T18:00:00Z",
			"services": []
		}`))
		if !errors.Is(err, ErrHostInvalido) || !strings.Contains(err.Error(), "host") {
			t.Fatalf("host %q: err = %v, quiero ErrHostInvalido", host, err)
		}
	}
}

func TestDecodeFechaAusente(t *testing.T) {
	for _, scanned := range []string{`"scanned_at": "",`, `"scanned_at": "ayer",`, ``} {
		_, err := Decode(strings.NewReader(`{
			"contract_version": 1,
			"host": "ci-web-01",
			` + scanned + `
			"services": []
		}`))
		if !errors.Is(err, ErrFechaAusente) || !strings.Contains(err.Error(), "scanned_at") {
			t.Fatalf("scanned_at %q: err = %v, quiero ErrFechaAusente", scanned, err)
		}
	}
}

func TestDecodeServicioInvalido(t *testing.T) {
	cases := []string{
		`{"name": ""}`,
		`{"name": "a/b"}`,
		`{"name": "` + strings.Repeat("a", 201) + `"}`,
		`{"name": "apache2", "cpe": {"vendor": "", "product": "http_server"}}`,
		`{"name": "apache2", "cpe": {"vendor": "apache", "product": ""}}`,
	}
	for _, servicio := range cases {
		_, err := Decode(strings.NewReader(`{
			"contract_version": 1,
			"host": "ci-web-01",
			"scanned_at": "2026-12-06T18:00:00Z",
			"services": [` + servicio + `]
		}`))
		if !errors.Is(err, ErrServicioInvalido) || !strings.Contains(err.Error(), "servicio") {
			t.Fatalf("%s: err = %v, quiero ErrServicioInvalido", servicio, err)
		}
	}
}
