package history_test

import (
	"testing"
	"time"

	"github.com/fabian/api-noticias-y-cves/internal/history"
	"github.com/fabian/api-noticias-y-cves/internal/store"
)

func finding(key, severity, priority string, exploited bool) store.Finding {
	return store.Finding{
		Key:       key,
		Kind:      store.FindingCVE,
		Severity:  severity,
		Priority:  priority,
		Exploited: exploited,
		Service:   "apache2",
	}
}

func TestComparePrimerEscaneoSinAnterior(t *testing.T) {
	current := &store.Scan{
		ID:        2,
		ScannedAt: time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC),
		Findings:  []store.Finding{finding("cve:CVE-2026-0001:apache2", "ALTA", "actuar", false)},
	}

	diff := history.Compare(nil, current)

	if diff.HasPrevious {
		t.Fatal("el primer escaneo no tiene anterior")
	}
	if diff.Message != "sin escaneo anterior" {
		t.Fatalf("mensaje = %q", diff.Message)
	}
	if len(diff.New) != 0 || len(diff.Resolved) != 0 || len(diff.Changed) != 0 {
		t.Fatalf("el primer escaneo no debe marcar hallazgos: %+v", diff)
	}
	if diff.New == nil || diff.Resolved == nil || diff.Changed == nil {
		t.Fatalf("las listas deben ser vacías, no nil: %+v", diff)
	}
}

func TestCompareNuevoYResuelto(t *testing.T) {
	previous := &store.Scan{
		ID:        7,
		ScannedAt: time.Date(2026, 12, 3, 9, 0, 0, 0, time.UTC),
		Findings: []store.Finding{
			finding("cve:CVE-2026-0001:apache2", "ALTA", "actuar", false),
			finding("cve:CVE-2026-0002:apache2", "MEDIA", "revisar", false),
		},
	}
	current := &store.Scan{
		ID:        8,
		ScannedAt: time.Date(2026, 12, 4, 9, 0, 0, 0, time.UTC),
		Findings: []store.Finding{
			finding("cve:CVE-2026-0002:apache2", "MEDIA", "revisar", false),
			finding("cve:CVE-2026-0003:apache2", "ALTA", "actuar", false),
		},
	}

	diff := history.Compare(previous, current)

	if !diff.HasPrevious || diff.PreviousScanID != 7 {
		t.Fatalf("anterior = %+v", diff)
	}
	if diff.HasPrevious && (diff.PreviousScannedAt == nil || !diff.PreviousScannedAt.Equal(previous.ScannedAt)) {
		t.Fatalf("fecha anterior = %v", diff.PreviousScannedAt)
	}
	if keys(diff.New) != "cve:CVE-2026-0003:apache2" {
		t.Fatalf("nuevos = %v", keys(diff.New))
	}
	if keys(diff.Resolved) != "cve:CVE-2026-0001:apache2" {
		t.Fatalf("resueltos = %v", keys(diff.Resolved))
	}
	if len(diff.Changed) != 0 {
		t.Fatalf("cambiados = %+v", diff.Changed)
	}
}

func TestCompareCVEQueEntraAlKEV(t *testing.T) {
	previous := &store.Scan{ID: 1, Findings: []store.Finding{
		finding("cve:CVE-2024-38475:apache2", "ALTA", "revisar", false),
	}}
	current := &store.Scan{ID: 2, Findings: []store.Finding{
		finding("cve:CVE-2024-38475:apache2", "ALTA", "revisar", true),
	}}

	diff := history.Compare(previous, current)

	if len(diff.Changed) != 1 {
		t.Fatalf("cambiados = %+v", diff.Changed)
	}
	change := diff.Changed[0]
	if !change.State.Exploited || change.Previous == nil || change.Previous.Exploited {
		t.Fatalf("estado = %+v / anterior = %+v", change.State, change.Previous)
	}
	if !contains(change.Fields, "explotación") {
		t.Fatalf("campos = %v", change.Fields)
	}
}

func TestCompareSeveridadYPrioridad(t *testing.T) {
	previous := &store.Scan{ID: 1, Findings: []store.Finding{
		finding("cve:CVE-2026-0001:apache2", "media", "revisar", false),
	}}
	current := &store.Scan{ID: 2, Findings: []store.Finding{
		finding("cve:CVE-2026-0001:apache2", "CRÍTICA", "actuar", false),
	}}

	diff := history.Compare(previous, current)

	if len(diff.Changed) != 1 {
		t.Fatalf("cambiados = %+v", diff.Changed)
	}
	change := diff.Changed[0]
	if !contains(change.Fields, "severidad") || !contains(change.Fields, "prioridad") {
		t.Fatalf("campos = %v", change.Fields)
	}
	if change.State.Severity != "CRÍTICA" || change.State.Priority != "actuar" {
		t.Fatalf("estado = %+v", change.State)
	}
	if change.Previous == nil || change.Previous.Severity != "media" {
		t.Fatalf("anterior = %+v", change.Previous)
	}
}

func TestCompareIgnoraMayusculasYEspacios(t *testing.T) {
	previous := &store.Scan{ID: 1, Findings: []store.Finding{
		finding("cve:CVE-2026-0001:apache2", "alta", " revisar ", false),
	}}
	current := &store.Scan{ID: 2, Findings: []store.Finding{
		finding("cve:CVE-2026-0001:apache2", "ALTA", "REVISAR", false),
	}}

	diff := history.Compare(previous, current)

	if len(diff.Changed) != 0 {
		t.Fatalf("no debía cambiar: %+v", diff.Changed)
	}
}

func TestCompareResueltoConservaElEstadoAnterior(t *testing.T) {
	previous := &store.Scan{ID: 1, Findings: []store.Finding{
		finding("exposure:telnet:tcp/23", "alta", "", false),
	}}
	current := &store.Scan{ID: 2}

	diff := history.Compare(previous, current)

	if len(diff.Resolved) != 1 {
		t.Fatalf("resueltos = %+v", diff.Resolved)
	}
	resolved := diff.Resolved[0]
	if resolved.State.Severity != "alta" || resolved.Previous != nil {
		t.Fatalf("resuelto = %+v", resolved)
	}
}

func TestCompareOrdenaPorTipoYClave(t *testing.T) {
	previous := &store.Scan{ID: 1}
	current := &store.Scan{ID: 2, Findings: []store.Finding{
		{Key: "cve:z", Kind: store.FindingCVE},
		{Key: "exposure:b", Kind: store.FindingExposure},
		{Key: "cve:a", Kind: store.FindingCVE},
	}}

	diff := history.Compare(previous, current)

	if got, want := keys(diff.New), "cve:a,cve:z,exposure:b"; got != want {
		t.Fatalf("orden = %q, quiero %q", got, want)
	}
}

func keys(changes []history.Change) string {
	out := ""
	for _, change := range changes {
		if out != "" {
			out += ","
		}
		out += change.Key
	}
	return out
}

func contains(values []string, want string) bool {
	for _, value := range values {
		if value == want {
			return true
		}
	}
	return false
}
