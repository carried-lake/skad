package watchapp

import (
	"reflect"
	"testing"

	"github.com/fabian/skad/internal/catalog"
	"github.com/fabian/skad/internal/watchlist"
)

func TestMatchAgrupaPorCVEYDeduplicaEtiquetas(t *testing.T) {
	items := []watchlist.LocalItem{
		{ID: 1, Label: "apache http server", Aliases: []string{"apache2"}},
		{ID: 2, Label: "apache"},
		{ID: 3, Label: "php", Aliases: []string{"php8"}},
	}
	cves := []catalog.CVE{
		{CVEID: "CVE-2024-0001", Product: "apache2", Severity: "MEDIA"},
		{CVEID: "CVE-2024-0001", Product: "apache", Severity: "MEDIA"},
		{CVEID: "CVE-2024-0001", Product: "apache2", Severity: "MEDIA"},
		{CVEID: "CVE-2025-0002", Product: "php8", Severity: "ALTA"},
		{CVEID: "CVE-2026-0003", Product: "openssl", Severity: "CRITICA"},
	}

	matches := Match(items, cves)
	if len(matches) != 2 {
		t.Fatalf("matches = %#v, quiero 2", matches)
	}
	if matches[0].CVE.CVEID != "CVE-2025-0002" || !reflect.DeepEqual(matches[0].Labels, []string{"php"}) {
		t.Fatalf("primer match = %#v", matches[0])
	}
	if matches[1].CVE.CVEID != "CVE-2024-0001" {
		t.Fatalf("segundo match = %#v", matches[1])
	}
	want := []string{"apache", "apache http server"}
	if !reflect.DeepEqual(matches[1].Labels, want) {
		t.Fatalf("etiquetas = %#v, quiero %#v", matches[1].Labels, want)
	}
}

func TestMatchOrdenaPorSeveridadAnioEID(t *testing.T) {
	items := []watchlist.LocalItem{
		{ID: 1, Label: "apache http server", Aliases: []string{"apache2"}},
	}
	cves := []catalog.CVE{
		{CVEID: "CVE-2024-0005", Product: "apache2", Severity: "MEDIA"},
		{CVEID: "CVE-2025-0001", Product: "apache2", Severity: "MEDIA"},
		{CVEID: "CVE-2025-0009", Product: "apache2", Severity: "MEDIA"},
		{CVEID: "CVE-2026-0004", Product: "apache2", Severity: "CRITICA"},
		{CVEID: "CVE-2026-0002", Product: "apache2", Severity: "ALTA"},
		{CVEID: "CVE-2023-0001", Product: "apache2", Severity: "BAJA"},
		{CVEID: "CVE-2026-0003", Product: "apache2", Severity: "sin dato"},
	}

	matches := Match(items, cves)
	want := []string{
		"CVE-2026-0004",
		"CVE-2026-0002",
		"CVE-2025-0009",
		"CVE-2025-0001",
		"CVE-2024-0005",
		"CVE-2023-0001",
		"CVE-2026-0003",
	}
	if len(matches) != len(want) {
		t.Fatalf("matches = %#v, quiero %d", matches, len(want))
	}
	for i, id := range want {
		if matches[i].CVE.CVEID != id {
			t.Fatalf("matches[%d] = %s, quiero %s", i, matches[i].CVE.CVEID, id)
		}
		if !reflect.DeepEqual(matches[i].Labels, []string{"apache http server"}) {
			t.Fatalf("etiquetas[%d] = %#v", i, matches[i].Labels)
		}
	}
}
