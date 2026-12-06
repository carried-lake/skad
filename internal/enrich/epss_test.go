package enrich

import (
	"os"
	"testing"
)

const epssPayload = `#model_version:v2026.06.15,score_date:2026-12-04T12:00:22Z
cve,epss,percentile
CVE-2024-38475,0.99957,0.99974
CVE-2021-41773,0.99992,0.99985
CVE-2012-1459,0.9998,0.99979
`

func TestParseEPSSFiltraIDs(t *testing.T) {
	catalog, err := ParseEPSS([]byte(epssPayload), []string{"cve-2024-38475"})
	if err != nil {
		t.Fatalf("ParseEPSS: %v", err)
	}
	if got := catalog.ScoreDate.Format("2006-01-02"); got != "2026-12-04" {
		t.Fatalf("fecha de scores = %q", got)
	}
	if catalog.ModelVersion != "v2026.06.15" {
		t.Fatalf("modelo = %q", catalog.ModelVersion)
	}
	if len(catalog.Scores) != 1 {
		t.Fatalf("scores = %+v", catalog.Scores)
	}
	entry, ok := catalog.Scores["CVE-2024-38475"]
	if !ok {
		t.Fatalf("falta el CVE filtrado: %+v", catalog.Scores)
	}
	if entry.Score != 0.99957 || entry.Percentile != 0.99974 {
		t.Fatalf("entrada = %+v", entry)
	}
}

func TestParseEPSSSinFiltroGuardaTodo(t *testing.T) {
	catalog, err := ParseEPSS([]byte(epssPayload), nil)
	if err != nil {
		t.Fatalf("ParseEPSS: %v", err)
	}
	if len(catalog.Scores) != 3 {
		t.Fatalf("scores = %d, quiero 3", len(catalog.Scores))
	}
}

func TestParseEPSSRechazaFormato(t *testing.T) {
	cases := map[string]string{
		"sin cabecera":   "#model_version:v1\nCVE-2024-38475,0.5,0.5\n",
		"cabecera mala":  "cve,score,percentile\nCVE-2024-38475,0.5,0.5\n",
		"fila corta":     "cve,epss,percentile\nCVE-2024-38475,0.5\n",
		"score inválido": "cve,epss,percentile\nCVE-2024-38475,alto,0.5\n",
		"score fuera":    "cve,epss,percentile\nCVE-2024-38475,1.5,0.5\n",
		"sin filas":      "cve,epss,percentile\n",
	}
	for name, payload := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := ParseEPSS([]byte(payload), nil); err == nil {
				t.Fatal("esperaba error de formato")
			}
		})
	}
}

func TestParseEPSSDemoFixture(t *testing.T) {
	raw, err := os.ReadFile(demoPath(t, "epss.csv"))
	if err != nil {
		t.Fatalf("leer fixture: %v", err)
	}
	catalog, err := ParseEPSS(raw, nil)
	if err != nil {
		t.Fatalf("ParseEPSS: %v", err)
	}
	if len(catalog.Scores) != 6 {
		t.Fatalf("scores = %d, quiero 6", len(catalog.Scores))
	}
	entry := catalog.Scores["CVE-2021-42013"]
	if entry.Score != 0.99964 {
		t.Fatalf("score = %v", entry.Score)
	}
	if _, ok := catalog.Scores["CVE-2026-0001"]; !ok {
		t.Fatal("falta el EPSS de la CVE Windows de la demo")
	}
}
