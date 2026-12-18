package cvesources

import (
	"errors"
	"os"
	"testing"
)

func readFixture(t *testing.T, name string) []byte {
	t.Helper()
	raw, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatalf("leer fixture %s: %v", name, err)
	}
	return raw
}

func TestDecodeCVE5Fixtures(t *testing.T) {
	record, err := DecodeCVE5(readFixture(t, "cve5-circl.json"))
	if err != nil {
		t.Fatalf("DecodeCVE5: %v", err)
	}
	if record.CVEID != "CVE-2021-44228" {
		t.Errorf("CVEID = %q", record.CVEID)
	}
	if record.Description == "" {
		t.Error("descripción vacía")
	}
	if record.Severity != "CRITICAL" {
		t.Errorf("Severity = %q, quería CRITICAL", record.Severity)
	}
	if record.CVSSScore == nil || *record.CVSSScore != 10 {
		t.Errorf("CVSSScore = %v, quería 10", record.CVSSScore)
	}
	if record.CVSSVector == "" {
		t.Error("vector CVSS vacío")
	}
	if record.Published.IsZero() {
		t.Error("fecha de publicación vacía")
	}
	if len(record.Products) == 0 {
		t.Error("sin productos affected")
	}
	if record.Products[0].Vendor == "" || record.Products[0].Product == "" {
		t.Errorf("producto incompleto: %+v", record.Products[0])
	}
}

func TestDecodeCVE5SeverityPriority(t *testing.T) {
	payload := []byte(`{
		"cveMetadata": {"cveId": "CVE-2026-0001", "datePublished": "2026-01-02T00:00:00.000Z"},
		"containers": {"cna": {
			"descriptions": [{"lang": "en", "value": "prueba"}],
			"metrics": [
				{"cvssV3_1": {"baseScore": 9.8, "baseSeverity": "CRITICAL", "vectorString": "CVSS:3.1/X"}},
				{"cvssV4_0": {"baseScore": 7.5, "baseSeverity": "HIGH", "vectorString": "CVSS:4.0/X"}}
			]
		}}
	}`)
	record, err := DecodeCVE5(payload)
	if err != nil {
		t.Fatalf("DecodeCVE5: %v", err)
	}
	if record.CVSSScore == nil || *record.CVSSScore != 9.8 {
		t.Errorf("CVSSScore = %v, quería 9.8", record.CVSSScore)
	}
	if record.Severity != "CRITICAL" {
		t.Errorf("Severity = %q", record.Severity)
	}

	soloV2 := []byte(`{
		"cveMetadata": {"cveId": "CVE-2026-0002"},
		"containers": {"cna": {
			"descriptions": [{"lang": "en", "value": "prueba"}],
			"metrics": [{"cvssV2_0": {"baseScore": 5.0, "vectorString": "AV:N/AC:L"}}]
		}}
	}`)
	record, err = DecodeCVE5(soloV2)
	if err != nil {
		t.Fatalf("DecodeCVE5 v2: %v", err)
	}
	if record.CVSSScore != nil || record.CVSSVector != "" {
		t.Errorf("v2 no debe aportar score ni vector: %v %q", record.CVSSScore, record.CVSSVector)
	}
}

func TestDecodeCVE5ProductosDePaquete(t *testing.T) {
	payload := []byte(`{
		"cveMetadata": {"cveId": "CVE-2026-154483"},
		"containers": {"cna": {
			"descriptions": [{"lang": "en", "value": "Clone"}],
			"affected": [{
				"collectionURL": "https://cpan.org/modules",
				"modules": ["Clone"],
				"packageName": "Clone",
				"packageURL": "pkg:cpan/Clone"
			}]
		}}
	}`)
	record, err := DecodeCVE5(payload)
	if err != nil {
		t.Fatalf("DecodeCVE5: %v", err)
	}
	if len(record.Products) != 1 {
		t.Fatalf("productos = %+v, esperado 1 de paquete", record.Products)
	}
	if record.Products[0].Vendor != "cpan" || record.Products[0].Product != "clone" {
		t.Fatalf("producto = %+v, esperado cpan/clone", record.Products[0])
	}
}

func TestDecodeCVE5Invalido(t *testing.T) {
	cases := map[string][]byte{
		"truncado":        []byte(`{"cveMetadata":`),
		"sin metadata":    []byte(`{"containers": {"cna": {"descriptions": [{"lang":"en","value":"x"}]}}}`),
		"sin descripción": []byte(`{"cveMetadata": {"cveId": "CVE-2026-0003"}}`),
	}
	for name, payload := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := DecodeCVE5(payload); !errors.Is(err, ErrInvalidPayload) {
				t.Fatalf("err = %v, quería ErrInvalidPayload", err)
			}
		})
	}
}
