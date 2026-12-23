package ingest

import (
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestDecodeValido(t *testing.T) {
	payload, err := Decode(strings.NewReader(`{
		"contract_version": 2,
		"host": "  CI-WEB-01 ",
		"agent_id": " 0B0E7C2D-3D5A-4D6E-9B0F-8F5F4A1C2D3E ",
		"scanned_at": "2026-12-06T18:00:00Z",
		"services": [
			{"name": "Apache2", "version": "2.4.66", "cpe": {"vendor": "Apache", "product": "HTTP_Server"}},
			{"name": "sin-cpe"}
		],
		"sources": [{"name": "osv", "updated_at": "2026-12-06T17:00:00Z"}]
	}`))
	if err != nil {
		t.Fatalf("Decode: %v", err)
	}

	if payload.ContractVersion != 2 {
		t.Fatalf("versión = %d", payload.ContractVersion)
	}
	if payload.Host != "ci-web-01" {
		t.Fatalf("host = %q, quiero normalizado a minúsculas", payload.Host)
	}
	if payload.AgentID != "0b0e7c2d-3d5a-4d6e-9b0f-8f5f4a1c2d3e" {
		t.Fatalf("agent_id = %q, quiero normalizado a minúsculas", payload.AgentID)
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

func TestDecodeExigeAgentID(t *testing.T) {
	cases := []string{
		`"agent_id": "",`,
		`"agent_id": "   ",`,
		``,
		`"agent_id": "con/barra",`,
		`"agent_id": "con espacio",`,
		`"agent_id": "` + strings.Repeat("a", 254) + `",`,
	}
	for _, agentID := range cases {
		_, err := Decode(strings.NewReader(`{
			"contract_version": 2,
			"host": "ci-web-01",
			` + agentID + `
			"scanned_at": "2026-12-06T18:00:00Z",
			"services": []
		}`))
		if !errors.Is(err, ErrAgenteInvalido) || !strings.Contains(err.Error(), "agent_id") {
			t.Fatalf("agent_id %q: err = %v, quiero ErrAgenteInvalido", agentID, err)
		}
	}
}

func TestDecodeRechazaV1(t *testing.T) {
	for _, version := range []int{1, 99} {
		_, err := Decode(strings.NewReader(`{
			"contract_version": ` + strconv.Itoa(version) + `,
			"host": "ci-web-01",
			"agent_id": "0b0e7c2d-3d5a-4d6e-9b0f-8f5f4a1c2d3e",
			"scanned_at": "2026-12-06T18:00:00Z",
			"services": []
		}`))
		if !errors.Is(err, ErrVersionDesconocida) || !strings.Contains(err.Error(), strconv.Itoa(version)) {
			t.Fatalf("versión %d: err = %v, quiero ErrVersionDesconocida nombrando %d", version, err, version)
		}
	}
}

func TestDecodeVersionDesconocida(t *testing.T) {
	_, err := Decode(strings.NewReader(`{
		"contract_version": 99,
		"host": "ci-web-01",
		"agent_id": "0b0e7c2d-3d5a-4d6e-9b0f-8f5f4a1c2d3e",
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
			"contract_version": 2,
			"host": "` + host + `",
			"agent_id": "0b0e7c2d-3d5a-4d6e-9b0f-8f5f4a1c2d3e",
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
			"contract_version": 2,
			"host": "ci-web-01",
			"agent_id": "0b0e7c2d-3d5a-4d6e-9b0f-8f5f4a1c2d3e",
			` + scanned + `
			"services": []
		}`))
		if !errors.Is(err, ErrFechaAusente) || !strings.Contains(err.Error(), "scanned_at") {
			t.Fatalf("scanned_at %q: err = %v, quiero ErrFechaAusente", scanned, err)
		}
	}
}

func TestDecodeMetadatosSO(t *testing.T) {
	payload, err := Decode(strings.NewReader(`{
		"contract_version": 2,
		"host": "ci-web-01",
		"agent_id": "0b0e7c2d-3d5a-4d6e-9b0f-8f5f4a1c2d3e",
		"scanned_at": "2026-12-06T18:00:00Z",
		"services": [],
		"distro": " debian ",
		"os_name": " Ubuntu ",
		"os_version": " 24.04 ",
		"os_build": "",
		"os_architecture": " x64 ",
		"package_backend": " dpkg ",
		"package_source": " os-release "
	}`))
	if err != nil {
		t.Fatalf("Decode: %v", err)
	}
	if payload.Distro != "debian" || payload.OSName != "Ubuntu" ||
		payload.OSVersion != "24.04" || payload.OSArchitecture != "x64" ||
		payload.PackageBackend != "dpkg" || payload.PackageSource != "os-release" {
		t.Fatalf("metadatos = %+v", payload)
	}
}

func TestDecodeEscaneoAntiguoSinSO(t *testing.T) {
	payload, err := Decode(strings.NewReader(`{
		"contract_version": 2,
		"host": "ci-web-01",
		"agent_id": "0b0e7c2d-3d5a-4d6e-9b0f-8f5f4a1c2d3e",
		"scanned_at": "2026-12-06T18:00:00Z",
		"services": [{"name": "apache2"}],
		"sources": []
	}`))
	if err != nil {
		t.Fatalf("Decode: %v", err)
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	for _, campo := range []string{"distro", "os_name", "os_version", "os_build",
		"os_architecture", "package_backend", "package_source"} {
		if strings.Contains(string(raw), `"`+campo+`":`) {
			t.Fatalf("el payload antiguo no debe emitir %s: %s", campo, raw)
		}
	}
}

func TestDecodeMetadatosSOInvalidos(t *testing.T) {
	campos := []string{"distro", "os_name", "os_version", "os_build",
		"os_architecture", "package_backend", "package_source"}
	for _, campo := range campos {
		for _, valor := range []string{`valor\u0001raro`, strings.Repeat("a", 201)} {
			body := `{
				"contract_version": 2,
				"host": "ci-web-01",
				"agent_id": "0b0e7c2d-3d5a-4d6e-9b0f-8f5f4a1c2d3e",
				"scanned_at": "2026-12-06T18:00:00Z",
				"services": [],
				"` + campo + `": "` + valor + `"
			}`
			_, err := Decode(strings.NewReader(body))
			if !errors.Is(err, ErrOSInvalido) || !strings.Contains(err.Error(), campo) {
				t.Fatalf("%s=%q: err = %v, quiero ErrOSInvalido nombrando %s", campo, valor, err, campo)
			}
		}
	}
}

func TestDecodeV3ConHallazgos(t *testing.T) {
	payload, err := Decode(strings.NewReader(`{
		"contract_version": 3,
		"host": "ci-web-01",
		"agent_id": "0b0e7c2d-3d5a-4d6e-9b0f-8f5f4a1c2d3e",
		"scanned_at": "2026-12-06T18:00:00Z",
		"services": [{"name": "apache2"}],
		"findings": [{
			"key": "cve:CVE-2026-0001:apache2",
			"cve_id": "CVE-2026-0001",
			"service": " Apache2 ",
			"version": "2.4.62-1~deb13u1",
			"fixed_version": "2.4.66-1~deb13u1",
			"severity": "ALTA",
			"evidence": "escucha en 0.0.0.0:80",
			"source": "osv"
		}]
	}`))
	if err != nil {
		t.Fatalf("Decode: %v", err)
	}
	if payload.ContractVersion != 3 || len(payload.Findings) != 1 {
		t.Fatalf("payload = %+v", payload)
	}
	f := payload.Findings[0]
	if f.Key != "cve:CVE-2026-0001:apache2" || f.CVEID != "CVE-2026-0001" ||
		f.Service != "apache2" || f.Version != "2.4.62-1~deb13u1" ||
		f.FixedVersion != "2.4.66-1~deb13u1" || f.Severity != "ALTA" ||
		f.Evidence != "escucha en 0.0.0.0:80" || f.Source != "osv" {
		t.Fatalf("finding = %+v", f)
	}
}

func TestDecodeV3ExigeFindings(t *testing.T) {
	_, err := Decode(strings.NewReader(`{
		"contract_version": 3,
		"host": "ci-web-01",
		"agent_id": "0b0e7c2d-3d5a-4d6e-9b0f-8f5f4a1c2d3e",
		"scanned_at": "2026-12-06T18:00:00Z",
		"services": []
	}`))
	if !errors.Is(err, ErrHallazgoInvalido) || !strings.Contains(err.Error(), "findings") {
		t.Fatalf("err = %v, quiero ErrHallazgoInvalido nombrando findings", err)
	}
}

func TestDecodeV3CampoObligatorio(t *testing.T) {
	campos := []string{"key", "cve_id", "service", "version", "severity", "evidence"}
	for _, campo := range campos {
		camposJSON := map[string]string{
			"key": "cve:CVE-2026-0001:apache2", "cve_id": "CVE-2026-0001",
			"service": "apache2", "version": "2.4.62-1", "severity": "ALTA",
			"evidence": "escucha en 0.0.0.0:80",
		}
		delete(camposJSON, campo)
		body := `{"contract_version":3,"host":"ci-web-01",` +
			`"agent_id":"0b0e7c2d-3d5a-4d6e-9b0f-8f5f4a1c2d3e",` +
			`"scanned_at":"2026-12-06T18:00:00Z","services":[],"findings":[{`
		primero := true
		for k, v := range camposJSON {
			if !primero {
				body += ","
			}
			primero = false
			body += `"` + k + `":"` + v + `"`
		}
		body += `}]}`
		_, err := Decode(strings.NewReader(body))
		if !errors.Is(err, ErrHallazgoInvalido) || !strings.Contains(err.Error(), campo) {
			t.Fatalf("falta %s: err = %v", campo, err)
		}
	}
}

func TestDecodeV3HallazgoInvalido(t *testing.T) {
	casos := []struct {
		campo string
		valor string
	}{
		{"key", `"` + strings.Repeat("a", 201) + `"`},
		{"cve_id", `"` + strings.Repeat("a", 129) + `"`},
		{"service", `"` + strings.Repeat("a", 201) + `"`},
		{"version", `"` + strings.Repeat("a", 201) + `"`},
		{"fixed_version", `"` + strings.Repeat("a", 201) + `"`},
		{"severity", `"` + strings.Repeat("a", 33) + `"`},
		{"evidence", `"` + strings.Repeat("a", 501) + `"`},
		{"source", `"` + strings.Repeat("a", 101) + `"`},
		{"evidence", `"raro\u0001"`},
	}
	for _, caso := range casos {
		body := `{"contract_version":3,"host":"ci-web-01",` +
			`"agent_id":"0b0e7c2d-3d5a-4d6e-9b0f-8f5f4a1c2d3e",` +
			`"scanned_at":"2026-12-06T18:00:00Z","services":[],"findings":[{` +
			`"key":"cve:CVE-2026-0001:apache2","cve_id":"CVE-2026-0001",` +
			`"service":"apache2","version":"2.4.62-1","severity":"ALTA",` +
			`"evidence":"ok",` + `"` + caso.campo + `":` + caso.valor + `}]}`
		_, err := Decode(strings.NewReader(body))
		if !errors.Is(err, ErrHallazgoInvalido) || !strings.Contains(err.Error(), caso.campo) {
			t.Fatalf("%s=%s: err = %v", caso.campo, caso.valor, err)
		}
	}
}

func TestDecodeV3KeyDuplicada(t *testing.T) {
	_, err := Decode(strings.NewReader(`{
		"contract_version": 3,
		"host": "ci-web-01",
		"agent_id": "0b0e7c2d-3d5a-4d6e-9b0f-8f5f4a1c2d3e",
		"scanned_at": "2026-12-06T18:00:00Z",
		"services": [],
		"findings": [
			{"key":"k","cve_id":"CVE-1","service":"a","version":"1","severity":"ALTA","evidence":"ok"},
			{"key":"k","cve_id":"CVE-2","service":"b","version":"2","severity":"BAJA","evidence":"ok"}
		]
	}`))
	if !errors.Is(err, ErrHallazgoInvalido) || !strings.Contains(err.Error(), "key") {
		t.Fatalf("err = %v, quiero ErrHallazgoInvalido nombrando key", err)
	}
}

func TestDecodeV3ListaVacia(t *testing.T) {
	payload, err := Decode(strings.NewReader(`{
		"contract_version": 3,
		"host": "ci-web-01",
		"agent_id": "0b0e7c2d-3d5a-4d6e-9b0f-8f5f4a1c2d3e",
		"scanned_at": "2026-12-06T18:00:00Z",
		"services": [],
		"findings": []
	}`))
	if err != nil {
		t.Fatalf("Decode: %v", err)
	}
	if payload.ContractVersion != 3 || payload.Findings == nil || len(payload.Findings) != 0 {
		t.Fatalf("findings = %#v", payload.Findings)
	}
}

func TestDecodeV2IgnoraFindings(t *testing.T) {
	payload, err := Decode(strings.NewReader(`{
		"contract_version": 2,
		"host": "ci-web-01",
		"agent_id": "0b0e7c2d-3d5a-4d6e-9b0f-8f5f4a1c2d3e",
		"scanned_at": "2026-12-06T18:00:00Z",
		"services": [],
		"findings": [{"id":"telnet-23","kind":"telnet","severity":"alta","service":"host","evidence":"x"}]
	}`))
	if err != nil {
		t.Fatalf("Decode: %v", err)
	}
	if payload.ContractVersion != 2 || len(payload.Findings) != 0 {
		t.Fatalf("payload = %+v", payload)
	}
}

func TestNormalizarHost(t *testing.T) {
	got, err := NormalizarHost("  CI-WEB-01 ")
	if err != nil || got != "ci-web-01" {
		t.Fatalf("NormalizarHost = %q/%v, quiero ci-web-01", got, err)
	}
	for _, host := range []string{"", "ci/web", "ci web", strings.Repeat("a", 254)} {
		if _, err := NormalizarHost(host); !errors.Is(err, ErrHostInvalido) {
			t.Fatalf("host %q: err = %v, quiero ErrHostInvalido", host, err)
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
			"contract_version": 2,
			"host": "ci-web-01",
			"agent_id": "0b0e7c2d-3d5a-4d6e-9b0f-8f5f4a1c2d3e",
			"scanned_at": "2026-12-06T18:00:00Z",
			"services": [` + servicio + `]
		}`))
		if !errors.Is(err, ErrServicioInvalido) || !strings.Contains(err.Error(), "servicio") {
			t.Fatalf("%s: err = %v, quiero ErrServicioInvalido", servicio, err)
		}
	}
}
