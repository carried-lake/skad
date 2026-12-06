package alert

import (
	"encoding/json"
	"testing"
	"time"
)

func TestEventoAlertaJSON(t *testing.T) {
	at := time.Date(2026, 12, 6, 15, 4, 5, 0, time.FixedZone("CL", -3*3600))
	epss := 0.91
	event := NewAlert(
		"alerta:cve:apache2:CVE-2026-0001:42",
		at,
		"vm-scan-01",
		"nuevo",
		Finding{
			Key:          "cve:apache2:CVE-2026-0001",
			Kind:         "cve",
			Service:      "apache2",
			Port:         "80 (todas)",
			CVEID:        "CVE-2026-0001",
			Severity:     "ALTA",
			Exposed:      true,
			KEV:          true,
			EPSS:         &epss,
			FixedVersion: "2.4.66-1",
			Evidence:     "escucha en 0.0.0.0:80",
			Source:       "trivy",
		},
		[]Source{{Name: "trivy", UpdatedAt: at}},
	)

	body, err := json.Marshal(event)
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}

	var raw map[string]any
	if err := json.Unmarshal(body, &raw); err != nil {
		t.Fatalf("Unmarshal: %v", err)
	}
	if raw["schema"] != Schema {
		t.Fatalf("schema = %v", raw["schema"])
	}
	if raw["id"] != "alerta:cve:apache2:CVE-2026-0001:42" {
		t.Fatalf("id = %v", raw["id"])
	}
	if raw["tipo"] != TipoAlerta {
		t.Fatalf("tipo = %v", raw["tipo"])
	}
	if raw["ocurrido_en"] != "2026-12-06T18:04:05Z" {
		t.Fatalf("ocurrido_en = %v", raw["ocurrido_en"])
	}
	if raw["host"] != "vm-scan-01" || raw["triage"] != "nuevo" {
		t.Fatalf("host/triage = %v/%v", raw["host"], raw["triage"])
	}
	hallazgo, ok := raw["hallazgo"].(map[string]any)
	if !ok {
		t.Fatalf("falta hallazgo: %v", raw["hallazgo"])
	}
	if hallazgo["key"] != "cve:apache2:CVE-2026-0001" || hallazgo["cve_id"] != "CVE-2026-0001" {
		t.Fatalf("hallazgo = %v", hallazgo)
	}
	if hallazgo["severity"] != "ALTA" || hallazgo["kev"] != true || hallazgo["epss"] != 0.91 {
		t.Fatalf("hallazgo = %v", hallazgo)
	}
	if _, ok := raw["resumen"]; ok {
		t.Fatalf("una alerta no debe traer resumen")
	}
}

func TestEventoResumenJSON(t *testing.T) {
	at := time.Date(2026, 12, 6, 8, 0, 0, 0, time.UTC)
	event := NewSummary("resumen:2026-12-06", at, "vm-scan-01",
		Summary{Actuar: 3, Revisar: 9, Silenciados: 2, Total: 14}, nil)

	body, err := json.Marshal(event)
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	var raw map[string]any
	if err := json.Unmarshal(body, &raw); err != nil {
		t.Fatalf("Unmarshal: %v", err)
	}
	if raw["tipo"] != TipoResumen || raw["id"] != "resumen:2026-12-06" {
		t.Fatalf("tipo/id = %v/%v", raw["tipo"], raw["id"])
	}
	resumen, ok := raw["resumen"].(map[string]any)
	if !ok {
		t.Fatalf("falta resumen: %v", raw["resumen"])
	}
	if resumen["actuar"] != float64(3) || resumen["revisar"] != float64(9) ||
		resumen["silenciados"] != float64(2) || resumen["total"] != float64(14) {
		t.Fatalf("resumen = %v", resumen)
	}
	if _, ok := raw["hallazgo"]; ok {
		t.Fatalf("un resumen no debe traer hallazgo")
	}
	if sources, ok := raw["sources"].([]any); !ok || len(sources) != 0 {
		t.Fatalf("sources = %v, quiero arreglo vacío", raw["sources"])
	}
}
