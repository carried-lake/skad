package news

import (
	"os"
	"testing"
	"time"
)

func TestParseAlertsFixture(t *testing.T) {
	data, err := os.ReadFile("../../demo/csirt-alerts.json")
	if err != nil {
		t.Fatalf("leer fixture: %v", err)
	}

	alerts, err := ParseAlerts(data)
	if err != nil {
		t.Fatalf("ParseAlerts: %v", err)
	}
	if len(alerts) != 3 {
		t.Fatalf("alertas = %d, quiero 3", len(alerts))
	}

	var php *Alert
	var ms *Alert
	for i := range alerts {
		switch alerts[i].Code {
		case "AVC26-00740":
			php = &alerts[i]
		case "AVC26-00739":
			ms = &alerts[i]
		}
	}
	if php == nil || ms == nil {
		t.Fatalf("faltan alertas AVC26-00740 o AVC26-00739: %+v", alerts)
	}
	if php.Title == "" || php.IncidentType == "" {
		t.Fatalf("alerta sin título o tipo: %+v", php)
	}
	if php.Date.Format("2006-01-02") != "2026-10-21" {
		t.Fatalf("fecha = %s", php.Date.Format(time.RFC3339))
	}
	if php.URL != "https://csirt.gob.cl/alertas/avc26-00740/" {
		t.Fatalf("url = %q", php.URL)
	}
	if !contains(ms.CVEs, "CVE-2026-93546") {
		t.Fatalf("AVC26-00739 no menciona CVE-2026-93546: %d CVEs", len(ms.CVEs))
	}
}

func TestParseAlertsNormalizaCVE(t *testing.T) {
	data := []byte(`{"count":1,"items":[{
		"code":"AVC26-00001","title":"Prueba","date":"2026-01-02T03:04:05Z",
		"incident_type":"Vulnerabilidad Crítica",
		"vulnerabilities":[
			{"code":" cve-2026-0001 ","source":"CVE"},
			{"code":"GHSA-xxxx-yyyy","source":"GHSA"},
			{"code":"","source":"CVE"}
		]
	}]}`)

	alerts, err := ParseAlerts(data)
	if err != nil {
		t.Fatalf("ParseAlerts: %v", err)
	}
	if len(alerts) != 1 {
		t.Fatalf("alertas = %d", len(alerts))
	}
	if len(alerts[0].CVEs) != 1 || alerts[0].CVEs[0] != "CVE-2026-0001" {
		t.Fatalf("cves = %#v", alerts[0].CVEs)
	}
}

func TestParseAlertsSinVulnerabilidades(t *testing.T) {
	data := []byte(`{"count":1,"items":[{
		"code":"ACF26-00001","title":"Campaña","date":"2026-01-02T03:04:05Z",
		"incident_type":"Campaña Fraudulenta","vulnerabilities":[]
	}]}`)

	alerts, err := ParseAlerts(data)
	if err != nil {
		t.Fatalf("ParseAlerts: %v", err)
	}
	if len(alerts) != 1 || len(alerts[0].CVEs) != 0 {
		t.Fatalf("alerta = %+v", alerts)
	}
}

func TestParseAlertsJSONInvalido(t *testing.T) {
	if _, err := ParseAlerts([]byte("{")); err == nil {
		t.Fatal("quiero error con JSON inválido")
	}
}

func TestParseAlertsSinItems(t *testing.T) {
	if _, err := ParseAlerts([]byte(`{"count":0}`)); err == nil {
		t.Fatal("quiero error si falta el campo items")
	}
}

func TestParseAlertsItemsVacio(t *testing.T) {
	alerts, err := ParseAlerts([]byte(`{"count":0,"items":[]}`))
	if err != nil {
		t.Fatalf("ParseAlerts: %v", err)
	}
	if len(alerts) != 0 {
		t.Fatalf("alertas = %d", len(alerts))
	}
}

func TestParseAlertsItemSinCodigo(t *testing.T) {
	data := []byte(`{"count":1,"items":[{"code":"","title":"x","date":"2026-01-02T03:04:05Z"}]}`)
	if _, err := ParseAlerts(data); err == nil {
		t.Fatal("quiero error con alerta sin código")
	}
}

func contains(values []string, want string) bool {
	for _, value := range values {
		if value == want {
			return true
		}
	}
	return false
}
