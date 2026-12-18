package inventory

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/fabian/skad/internal/catalog"
	"github.com/fabian/skad/internal/cvesources"
	"github.com/fabian/skad/internal/discovery"
	"github.com/fabian/skad/internal/enrich"
	"github.com/fabian/skad/internal/exposure"
	"github.com/fabian/skad/internal/history"
	"github.com/fabian/skad/internal/priority"
	"github.com/fabian/skad/internal/store"
)

type fakeRunner struct {
	outputs map[string][]byte
}

func (f *fakeRunner) Run(_ context.Context, name string, args ...string) ([]byte, error) {
	key := name
	if len(args) > 0 {
		key += " " + args[0]
	}
	if out, ok := f.outputs[key]; ok {
		return out, nil
	}
	return nil, nil
}

func writeFile(t *testing.T, name, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatalf("escribir %s: %v", name, err)
	}
	return path
}

const testMapping = `{
  "apache2": {
    "label": "Apache HTTP Server",
    "sources": ["apache2"],
    "units": ["apache2"],
    "images": [],
    "ports": [80, 443],
    "catalog": true
  },
  "mysql": {
    "label": "MySQL",
    "sources": ["mysql-server"],
    "units": ["mysql"],
    "images": ["mysql"],
    "ports": [3306],
    "catalog": false
  }
}`

const testCatalog = `{
  "snapshot": "2026-12-03",
  "products": [{"name": "apache2", "source": "apache2", "installed_version": "2.4.66-1", "reviewed": 2, "affecting": 1}],
  "cves": [
    {"cve_id": "CVE-2026-0002", "product": "apache2", "severity": "ALTA", "summary": "uno", "fixed_version": "2.4.67-1", "status": "afecta", "source": "apache2"},
    {"cve_id": "CVE-2025-0001", "product": "apache2", "severity": "MEDIA", "summary": "dos", "fixed_version": "2.4.66-1", "status": "no_afecta", "source": "apache2"}
  ]
}`

func TestLoadFixturesCruzaInventarioYCatalogo(t *testing.T) {
	runner := &fakeRunner{outputs: map[string][]byte{
		"systemctl list-units": []byte(`[{"unit":"apache2.service","description":"Apache"}]`),
		"systemctl show": []byte(`Id=apache2.service
ExecStart={ path=/usr/sbin/apache2 ; argv[]=/usr/sbin/apache2 -k start ; }

`),
		"dpkg-query -W": []byte("apache2\tapache2\t2.4.66-1\n"),
		"dpkg-query -S": []byte("apache2: /usr/sbin/apache2\n"),
		"ss -ltnH":      []byte("LISTEN 0 511 0.0.0.0:80 0.0.0.0:*\n"),
		"podman ps":     []byte(`[]`),
	}}

	bundle, err := Load(context.Background(), Options{
		MappingPath: writeFile(t, "mapping.json", testMapping),
		CatalogPath: writeFile(t, "catalog.json", testCatalog),
		Fixtures:    true,
		Runner:      runner,
	})
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	defer bundle.Close()

	if bundle.Source != SourceFixtures {
		t.Fatalf("origen = %q, quiero %q", bundle.Source, SourceFixtures)
	}
	if bundle.Snapshot != "2026-12-03" {
		t.Fatalf("snapshot = %q", bundle.Snapshot)
	}

	if len(bundle.Inventory.Services) != 1 {
		t.Fatalf("servicios = %+v", bundle.Inventory.Services)
	}
	service := bundle.Inventory.Services[0]
	if service.Name != "apache2" || service.Product != "apache2" {
		t.Fatalf("servicio = %+v", service)
	}
	if service.Version != "2.4.66-1" {
		t.Fatalf("versión = %q", service.Version)
	}
	if len(service.Ports) != 1 || service.Ports[0] != 80 {
		t.Fatalf("puertos = %+v", service.Ports)
	}
	if service.CVEs != 1 || service.Reviewed != 2 {
		t.Fatalf("conteos = %d/%d", service.CVEs, service.Reviewed)
	}

	want := struct {
		Services  int
		All       int
		Mapped    int
		Reviewed  int
		Affecting int
	}{1, 1, 1, 2, 1}
	got := bundle.Inventory.Totals
	if got.Services != want.Services || got.All != want.All || got.Mapped != want.Mapped ||
		got.Reviewed != want.Reviewed || got.Affecting != want.Affecting {
		t.Fatalf("totales = %+v", got)
	}
}

func TestCandidatosIncluyenUnidadesDelProducto(t *testing.T) {
	inv := &discovery.Inventory{All: []discovery.Service{
		{Name: "smbd", Kind: discovery.KindSystemd, Unit: "smbd.service", Product: "samba"},
		{Name: "nmbd", Kind: discovery.KindSystemd, Unit: "nmbd.service", Product: "samba"},
	}}
	candidates := buildCandidates(inv, nil, []catalog.CVE{{
		CVEID: "CVE-2020-1472", Product: "samba", Severity: "CRÍTICA",
		FixedVersion: "2:4.22.12+dfsg-0+deb13u1", Status: "afecta", Source: "samba",
	}})
	if len(candidates) != 1 {
		t.Fatalf("candidatos = %+v", candidates)
	}
	if got := strings.Join(candidates[0].Units, ","); got != "nmbd,smbd" {
		t.Fatalf("unidades = %q, quiero nmbd,smbd", got)
	}
}

func TestContratoJSONDelInventario(t *testing.T) {
	inv := &discovery.Inventory{
		Snapshot: "2026-12-03",
		Services: []discovery.Service{{
			Name:    "apache2",
			Kind:    discovery.KindSystemd,
			Version: "2.4.66",
			Product: "apache2",
			Ports:   []int{80},
			Listening: []discovery.ListeningPort{{
				Port: 80, Scope: discovery.ScopeTodas, Addresses: []string{"0.0.0.0"},
			}},
			CVEs:     0,
			Reviewed: 261,
			Unit:     "apache2.service",
			Mapped:   true,
			Catalog:  true,
		}},
		Totals: discovery.Totals{Services: 1, All: 1, Mapped: 1, Reviewed: 261},
	}

	raw, err := json.Marshal(inv)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}

	var top map[string]json.RawMessage
	if err := json.Unmarshal(raw, &top); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	for _, key := range []string{"snapshot", "services", "totals"} {
		if _, ok := top[key]; !ok {
			t.Fatalf("falta %q en el contrato: %s", key, raw)
		}
	}
	for _, key := range []string{"all", "warnings"} {
		if _, ok := top[key]; ok {
			t.Fatalf("%q no debe viajar en el JSON: %s", key, raw)
		}
	}

	var services []map[string]json.RawMessage
	if err := json.Unmarshal(top["services"], &services); err != nil {
		t.Fatalf("services: %v", err)
	}
	want := []string{"name", "kind", "version", "product", "ports", "listening", "cves", "reviewed"}
	for _, key := range want {
		if _, ok := services[0][key]; !ok {
			t.Fatalf("falta services[0].%s: %s", key, raw)
		}
	}
	if got := string(services[0]["listening"]); !strings.Contains(got, `"scope":"todas"`) {
		t.Fatalf("listening sin ámbito: %s", got)
	}
	for _, key := range []string{"unit", "image", "label", "mapped", "catalog"} {
		if _, ok := services[0][key]; ok {
			t.Fatalf("services[0].%s es interno y no debe viajar: %s", key, raw)
		}
	}
}

func TestLoadSinCatalogoDegradaSinError(t *testing.T) {
	runner := &fakeRunner{outputs: map[string][]byte{
		"systemctl list-units": []byte(`[]`),
		"systemctl show":       []byte(""),
		"dpkg-query -W":        []byte(""),
		"ss -ltnH":             []byte(""),
		"podman ps":            []byte(`[]`),
	}}

	bundle, err := Load(context.Background(), Options{
		MappingPath: writeFile(t, "mapping.json", testMapping),
		CatalogPath: filepath.Join(t.TempDir(), "no-existe.json"),
		Distro:      discovery.DistroDebian,
		Runner:      runner,
	})
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	defer bundle.Close()

	if bundle.Source != SourceNone {
		t.Fatalf("origen = %q, quiero %q", bundle.Source, SourceNone)
	}
	if bundle.Catalog != nil {
		t.Fatal("no debía cargar un catálogo inexistente")
	}
	if bundle.Inventory == nil {
		t.Fatal("el inventario debe seguir disponible sin catálogo")
	}
	if len(bundle.Warnings) == 0 {
		t.Fatal("esperaba un warning por el catálogo faltante")
	}
}

type recordingSaver struct {
	scans []store.Scan
}

func (r *recordingSaver) SaveScan(_ context.Context, scan store.Scan) (int64, error) {
	scan.ID = int64(len(r.scans) + 1)
	r.scans = append(r.scans, scan)
	return scan.ID, nil
}

func (r *recordingSaver) LatestScan(context.Context) (*store.Scan, error) {
	if len(r.scans) == 0 {
		return nil, store.ErrNotFound
	}
	latest := r.scans[len(r.scans)-1]
	return &latest, nil
}

type failingSaver struct {
	err error
}

func (f failingSaver) SaveScan(context.Context, store.Scan) (int64, error) {
	return 0, f.err
}

func (f failingSaver) LatestScan(context.Context) (*store.Scan, error) {
	return nil, store.ErrNotFound
}

func TestLoadGuardaElEscaneo(t *testing.T) {
	runner := &fakeRunner{outputs: map[string][]byte{
		"systemctl list-units": []byte(`[]`),
		"systemctl show":       []byte(""),
		"dpkg-query -W":        []byte(""),
		"ss -ltnH":             []byte(""),
		"podman ps":            []byte(`[]`),
	}}
	saver := &recordingSaver{}

	bundle, err := Load(context.Background(), Options{
		MappingPath: writeFile(t, "mapping.json", testMapping),
		CatalogPath: writeFile(t, "catalog.json", testCatalog),
		Fixtures:    true,
		Runner:      runner,
		Saver:       saver,
	})
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	defer bundle.Close()

	if len(saver.scans) != 1 {
		t.Fatalf("escaneos guardados = %d, quiero 1", len(saver.scans))
	}
	scan := saver.scans[0]
	if scan.ScannedAt.IsZero() {
		t.Fatal("el escaneo no llevó fecha")
	}
	var inventory map[string]json.RawMessage
	if err := json.Unmarshal(scan.Inventory, &inventory); err != nil {
		t.Fatalf("inventario guardado: %v", err)
	}
	if _, ok := inventory["services"]; !ok {
		t.Fatalf("inventario guardado sin services: %s", scan.Inventory)
	}
	if bundle.Diff == nil || bundle.Diff.HasPrevious || bundle.Diff.Message != "sin escaneo anterior" {
		t.Fatalf("diff del primer escaneo = %+v", bundle.Diff)
	}
	if len(bundle.Warnings) != 0 {
		t.Fatalf("warnings inesperados: %v", bundle.Warnings)
	}
}

func hasFindingKind(findings []store.Finding, kind string) bool {
	for _, finding := range findings {
		if finding.Kind == kind {
			return true
		}
	}
	return false
}

func TestLoadConSaverRotoAgregaWarning(t *testing.T) {
	runner := &fakeRunner{outputs: map[string][]byte{
		"systemctl list-units": []byte(`[]`),
		"systemctl show":       []byte(""),
		"dpkg-query -W":        []byte(""),
		"ss -ltnH":             []byte(""),
		"podman ps":            []byte(`[]`),
	}}

	bundle, err := Load(context.Background(), Options{
		MappingPath: writeFile(t, "mapping.json", testMapping),
		CatalogPath: writeFile(t, "catalog.json", testCatalog),
		Fixtures:    true,
		Runner:      runner,
		Saver:       failingSaver{err: errors.New("disco lleno")},
	})
	if err != nil {
		t.Fatalf("Load no debe fallar por el historial: %v", err)
	}
	defer bundle.Close()

	found := false
	for _, warning := range bundle.Warnings {
		if strings.Contains(warning, "no se pudo guardar el escaneo") {
			found = true
		}
	}
	if !found {
		t.Fatalf("falta el warning del historial: %v", bundle.Warnings)
	}
	if bundle.Inventory == nil {
		t.Fatal("el inventario debe seguir disponible")
	}
}

const catalogPrimerEscaneo = `{
  "snapshot": "2026-12-03",
  "products": [{"name": "apache2", "source": "apache2", "installed_version": "2.4.66-1", "reviewed": 1, "affecting": 1}],
  "cves": [
    {"cve_id": "CVE-2026-0002", "product": "apache2", "severity": "ALTA", "summary": "uno", "fixed_version": "2.4.67-1", "status": "afecta", "source": "apache2"}
  ]
}`

const catalogSegundoEscaneo = `{
  "snapshot": "2026-12-04",
  "products": [{"name": "apache2", "source": "apache2", "installed_version": "2.4.66-1", "reviewed": 1, "affecting": 1}],
  "cves": [
    {"cve_id": "CVE-2026-0003", "product": "apache2", "severity": "CRÍTICA", "summary": "dos", "fixed_version": "2.4.68-1", "status": "afecta", "source": "apache2"}
  ]
}`

func TestLoadDiffEntreEscaneos(t *testing.T) {
	runner := &fakeRunner{outputs: map[string][]byte{
		"systemctl list-units": []byte(`[{"unit":"apache2.service","description":"Apache"}]`),
		"systemctl show": []byte(`Id=apache2.service
ExecStart={ path=/usr/sbin/apache2 ; argv[]=/usr/sbin/apache2 -k start ; }

`),
		"dpkg-query -W": []byte("apache2\tapache2\t2.4.66-1\n"),
		"dpkg-query -S": []byte("apache2: /usr/sbin/apache2\n"),
		"ss -ltnH":      []byte("LISTEN 0 511 0.0.0.0:80 0.0.0.0:*\n"),
		"podman ps":     []byte(`[]`),
	}}
	mappingPath := writeFile(t, "mapping.json", testMapping)
	saver := &recordingSaver{}

	load := func(catalog string) *Bundle {
		t.Helper()
		bundle, err := Load(context.Background(), Options{
			MappingPath: mappingPath,
			CatalogPath: writeFile(t, "catalog.json", catalog),
			Fixtures:    true,
			Runner:      runner,
			Saver:       saver,
		})
		if err != nil {
			t.Fatalf("Load: %v", err)
		}
		return bundle
	}

	first := load(catalogPrimerEscaneo)
	defer first.Close()
	if first.Diff == nil || first.Diff.HasPrevious || first.Diff.Message != "sin escaneo anterior" {
		t.Fatalf("diff del primer escaneo = %+v", first.Diff)
	}

	second := load(catalogSegundoEscaneo)
	defer second.Close()
	if second.Diff == nil || !second.Diff.HasPrevious || second.Diff.PreviousScanID == 0 {
		t.Fatalf("diff del segundo escaneo = %+v", second.Diff)
	}
	if got, want := changeKeys(second.Diff.New), "cve:CVE-2026-0003:apache2"; got != want {
		t.Fatalf("nuevos = %q, quiero %q", got, want)
	}
	if got, want := changeKeys(second.Diff.Resolved), "cve:CVE-2026-0002:apache2"; got != want {
		t.Fatalf("resueltos = %q, quiero %q", got, want)
	}
	if len(second.Diff.Changed) != 0 {
		t.Fatalf("cambiados = %+v", second.Diff.Changed)
	}
}

func changeKeys(changes []history.Change) string {
	keys := make([]string, 0, len(changes))
	for _, change := range changes {
		keys = append(keys, change.Key)
	}
	return strings.Join(keys, ",")
}

func TestLoadEnriquecimientoMarcaCVEs(t *testing.T) {
	runner := &fakeRunner{outputs: map[string][]byte{
		"systemctl list-units": []byte(`[{"unit":"apache2.service","description":"Apache"}]`),
		"systemctl show": []byte(`Id=apache2.service
ExecStart={ path=/usr/sbin/apache2 ; argv[]=/usr/sbin/apache2 -k start ; }

`),
		"dpkg-query -W": []byte("apache2\tapache2\t2.4.66-1\n"),
		"dpkg-query -S": []byte("apache2: /usr/sbin/apache2\n"),
		"ss -ltnH":      []byte("LISTEN 0 511 0.0.0.0:80 0.0.0.0:*\n"),
		"podman ps":     []byte(`[]`),
	}}

	catalogPayload := `{
	  "snapshot": "2026-12-03",
	  "products": [{"name": "apache2", "source": "apache2", "installed_version": "2.4.66-1", "reviewed": 2, "affecting": 0}],
	  "cves": [
	    {"cve_id": "CVE-2024-38475", "product": "apache2", "severity": "ALTA", "summary": "uno", "fixed_version": "2.4.67-1", "status": "no_afecta", "source": "apache2"},
	    {"cve_id": "CVE-2021-42013", "product": "apache2", "severity": "ALTA", "summary": "dos", "fixed_version": "2.4.66-1", "status": "no_afecta", "source": "apache2"}
	  ]
	}`

	bundle, err := Load(context.Background(), Options{
		MappingPath: writeFile(t, "mapping.json", testMapping),
		CatalogPath: writeFile(t, "catalog.json", catalogPayload),
		Fixtures:    true,
		Runner:      runner,
		Enricher: enrich.New(enrich.Options{
			Fixtures: true,
			KEVPath:  filepath.Join("..", "..", "demo", "kev.json"),
			EPSSPath: filepath.Join("..", "..", "demo", "epss.csv"),
		}),
	})
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	defer bundle.Close()

	cves, err := bundle.Catalog.ByProducts(context.Background(), []string{"apache2"})
	if err != nil {
		t.Fatalf("ByProducts: %v", err)
	}
	byID := make(map[string]catalog.CVE)
	for _, cve := range cves {
		byID[cve.CVEID] = cve
	}
	kev := byID["CVE-2024-38475"]
	if !kev.KEV || kev.KEVDateAdded != "2025-05-01" {
		t.Fatalf("CVE-2024-38475 sin KEV: %+v", kev)
	}
	if kev.EPSS == nil || *kev.EPSS != 0.99957 {
		t.Fatalf("CVE-2024-38475 sin EPSS: %+v", kev)
	}
	outside := byID["CVE-2021-42013"]
	if outside.KEV || outside.EPSS == nil {
		t.Fatalf("CVE-2021-42013 = %+v", outside)
	}
	if len(bundle.Sources) != 2 {
		t.Fatalf("fuentes = %+v", bundle.Sources)
	}
}

func TestLoadEnriquecimientoRotoAgregaWarning(t *testing.T) {
	runner := &fakeRunner{outputs: map[string][]byte{
		"systemctl list-units": []byte(`[{"unit":"apache2.service","description":"Apache"}]`),
		"systemctl show": []byte(`Id=apache2.service
ExecStart={ path=/usr/sbin/apache2 ; argv[]=/usr/sbin/apache2 -k start ; }

`),
		"dpkg-query -W": []byte("apache2\tapache2\t2.4.66-1\n"),
		"dpkg-query -S": []byte("apache2: /usr/sbin/apache2\n"),
		"ss -ltnH":      []byte("LISTEN 0 511 0.0.0.0:80 0.0.0.0:*\n"),
		"podman ps":     []byte(`[]`),
	}}

	bundle, err := Load(context.Background(), Options{
		MappingPath: writeFile(t, "mapping.json", testMapping),
		CatalogPath: writeFile(t, "catalog.json", testCatalog),
		Fixtures:    true,
		Runner:      runner,
		Enricher: enrich.New(enrich.Options{
			Fixtures: true,
			KEVPath:  writeFile(t, "kev-roto.json", `{"vulnerabilities":`),
			EPSSPath: filepath.Join("..", "..", "demo", "epss.csv"),
		}),
	})
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	defer bundle.Close()

	found := false
	for _, warning := range bundle.Warnings {
		if strings.Contains(warning, "KEV") {
			found = true
		}
	}
	if !found {
		t.Fatalf("falta el warning de KEV: %v", bundle.Warnings)
	}
}

func TestLoadDeteccionFallaUsaCatalogoJSON(t *testing.T) {
	runner := &fakeRunner{outputs: map[string][]byte{
		"systemctl list-units": []byte(`[{"unit":"apache2.service","description":"Apache"}]`),
		"systemctl show": []byte(`Id=apache2.service
ExecStart={ path=/usr/sbin/apache2 ; argv[]=/usr/sbin/apache2 -k start ; }

`),
		"dpkg-query -W": []byte("apache2\tapache2\t2.4.66-1\n"),
		"dpkg-query -S": []byte("apache2: /usr/sbin/apache2\n"),
		"ss -ltnH":      []byte("LISTEN 0 511 0.0.0.0:80 0.0.0.0:*\n"),
		"podman ps":     []byte(`[]`),
	}}

	bundle, err := Load(context.Background(), Options{
		MappingPath: writeFile(t, "mapping.json", testMapping),
		CatalogPath: writeFile(t, "catalog.json", testCatalog),
		Distro:      discovery.DistroDebian,
		Ecosystem:   "Debian:13",
		Runner:      runner,
		Native:      failingNative(),
	})
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	defer bundle.Close()

	if bundle.Source != SourceFixtures {
		t.Fatalf("origen = %q, quiero %q", bundle.Source, SourceFixtures)
	}
	if !warningsContain(bundle.Warnings, "nativa") {
		t.Fatalf("falta el warning de la fuente nativa: %v", bundle.Warnings)
	}
}

func TestOutputIncluyeHallazgosDeExposicion(t *testing.T) {
	bundle := &Bundle{
		Inventory: &discovery.Inventory{
			Snapshot: "2026-12-04",
			Services: []discovery.Service{},
			Totals:   discovery.Totals{},
		},
		Findings: []exposure.Finding{{
			ID: "exposure:telnet:tcp/23", Kind: exposure.KindTelnet,
			Severity: exposure.SeverityAlta, Service: "tcp/23", Evidence: "ss: 0.0.0.0:23 (todas)",
		}},
	}

	raw, err := json.Marshal(bundle.Output())
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var top map[string]json.RawMessage
	if err := json.Unmarshal(raw, &top); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	for _, key := range []string{"snapshot", "services", "totals", "findings"} {
		if _, ok := top[key]; !ok {
			t.Fatalf("falta %q: %s", key, raw)
		}
	}
	var findings []exposure.Finding
	if err := json.Unmarshal(top["findings"], &findings); err != nil {
		t.Fatalf("findings: %v", err)
	}
	if len(findings) != 1 || findings[0].Severity != exposure.SeverityAlta {
		t.Fatalf("findings = %+v", findings)
	}
}

func TestOutputIncluyePrioridadYHidden(t *testing.T) {
	candidates := []priority.Candidate{
		{Key: "cve:alta", Kind: priority.KindCVE, CVEID: "CVE-2026-0001", Severity: "ALTA", Exposed: true, KEV: true},
		{Key: "cve:media", Kind: priority.KindCVE, CVEID: "CVE-2026-0002", Severity: "MEDIA"},
		{Key: "cve:baja", Kind: priority.KindCVE, CVEID: "CVE-2026-0003", Severity: "BAJA"},
	}
	bundle := &Bundle{
		Inventory: &discovery.Inventory{Services: []discovery.Service{}},
		Priority:  priority.Build(candidates, priority.LevelAlta, priority.DefaultEPSSThreshold),
	}

	raw, err := json.Marshal(bundle.Output())
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var top map[string]json.RawMessage
	if err := json.Unmarshal(raw, &top); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	for _, key := range []string{"priority", "hidden"} {
		if _, ok := top[key]; !ok {
			t.Fatalf("falta %q: %s", key, raw)
		}
	}

	var report priority.Report
	if err := json.Unmarshal(top["priority"], &report); err != nil {
		t.Fatalf("priority: %v", err)
	}
	if report.LevelLabel != "ALTA" {
		t.Fatalf("min_severity = %q", report.LevelLabel)
	}
	if len(report.Actuar) != 1 || report.Actuar[0].CVEID != "CVE-2026-0001" {
		t.Fatalf("actuar = %+v", report.Actuar)
	}
	if report.HiddenRevisar.Media != 1 || report.HiddenRevisar.Baja != 1 {
		t.Fatalf("hidden revisar = %+v", report.HiddenRevisar)
	}

	var hidden priority.Hidden
	if err := json.Unmarshal(top["hidden"], &hidden); err != nil {
		t.Fatalf("hidden: %v", err)
	}
	if hidden.Total() != 2 {
		t.Fatalf("hidden total = %+v", hidden)
	}
}

func TestBuildPriorityMarcaAccionEnFindings(t *testing.T) {
	bundle := &Bundle{
		Inventory: &discovery.Inventory{},
		Findings: []exposure.Finding{{
			ID: "exposure:telnet:tcp/23", Kind: exposure.KindTelnet,
			Severity: exposure.SeverityAlta, Service: "host",
		}},
	}
	bundle.buildPriority(context.Background(), Options{})
	if bundle.Findings[0].Priority != string(priority.ActionActuar) {
		t.Fatalf("prioridad = %q, quiero %q", bundle.Findings[0].Priority, priority.ActionActuar)
	}
	if len(bundle.Priority.Actuar) != 1 {
		t.Fatalf("actuar = %+v", bundle.Priority.Actuar)
	}
}

func TestLoadClasificaPrioridadYGuardaAccion(t *testing.T) {
	catalogPayload := `{
  "snapshot": "2026-12-04",
  "products": [{"name": "apache2", "source": "apache2", "installed_version": "2.4.66-1", "reviewed": 1, "affecting": 1}],
  "cves": [
    {"cve_id": "CVE-2026-0002", "product": "apache2", "severity": "ALTA", "summary": "uno", "fixed_version": "2.4.67-1", "status": "afecta", "source": "apache2", "kev": true}
  ]
}`
	runner := &fakeRunner{outputs: map[string][]byte{
		"systemctl list-units": []byte(`[{"unit":"apache2.service","description":"Apache"}]`),
		"systemctl show": []byte(`Id=apache2.service
ExecStart={ path=/usr/sbin/apache2 ; argv[]=/usr/sbin/apache2 -k start ; }

`),
		"dpkg-query -W": []byte("apache2\tapache2\t2.4.66-1\n"),
		"dpkg-query -S": []byte("apache2: /usr/sbin/apache2\n"),
		"ss -ltnH":      []byte("LISTEN 0 511 0.0.0.0:80 0.0.0.0:*\n"),
		"podman ps":     []byte(`[]`),
	}}

	bundle, err := Load(context.Background(), Options{
		MappingPath: writeFile(t, "mapping.json", testMapping),
		CatalogPath: writeFile(t, "catalog.json", catalogPayload),
		Fixtures:    true,
		Runner:      runner,
		MinSeverity: priority.LevelMedia,
	})
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	defer bundle.Close()

	if len(bundle.Priority.Actuar) != 1 {
		t.Fatalf("actuar = %+v", bundle.Priority.Actuar)
	}
	if bundle.Priority.Actuar[0].CVEID != "CVE-2026-0002" {
		t.Fatalf("CVE en actuar = %+v", bundle.Priority.Actuar[0])
	}
	if bundle.Priority.LevelLabel != "MEDIA" {
		t.Fatalf("nivel = %q", bundle.Priority.LevelLabel)
	}
}

func TestOutputSinHallazgosEsListaVacia(t *testing.T) {
	bundle := &Bundle{Inventory: &discovery.Inventory{Services: []discovery.Service{}}}
	raw, err := json.Marshal(bundle.Output())
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if !strings.Contains(string(raw), `"findings":[]`) {
		t.Fatalf("findings debe ser lista vacía: %s", raw)
	}
}

func TestOutputIncluyeDiffDelHistorial(t *testing.T) {
	bundle := &Bundle{
		Inventory: &discovery.Inventory{Services: []discovery.Service{}},
		Diff: &history.Diff{
			Message:  "sin escaneo anterior",
			New:      []history.Change{},
			Resolved: []history.Change{},
			Changed:  []history.Change{},
		},
	}

	raw, err := json.Marshal(bundle.Output())
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var top map[string]json.RawMessage
	if err := json.Unmarshal(raw, &top); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	changes, ok := top["changes"]
	if !ok {
		t.Fatalf("falta changes: %s", raw)
	}
	if !strings.Contains(string(changes), "sin escaneo anterior") {
		t.Fatalf("changes = %s", changes)
	}
}

func TestLoadEjecutaRevisionesDeExposicion(t *testing.T) {
	root := t.TempDir()
	home := filepath.Join(root, "bob")
	if err := os.MkdirAll(filepath.Join(home, ".ssh"), 0o700); err != nil {
		t.Fatalf("crear home: %v", err)
	}
	if err := os.WriteFile(filepath.Join(home, ".ssh", "authorized_keys"),
		[]byte("ssh-ed25519 AAAAB3Nza bob@demo\n"), 0o600); err != nil {
		t.Fatalf("escribir authorized_keys: %v", err)
	}

	runner := &fakeRunner{outputs: map[string][]byte{
		"systemctl list-units": []byte(`[{"unit":"apache2.service","description":"Apache"}]`),
		"systemctl show": []byte(`Id=apache2.service
ExecStart={ path=/usr/sbin/apache2 ; argv[]=/usr/sbin/apache2 -k start ; }

`),
		"dpkg-query -W": []byte("apache2\tapache2\t2.4.66-1\n"),
		"dpkg-query -S": []byte("apache2: /usr/sbin/apache2\n"),
		"ss -ltnH": []byte("LISTEN 0 511 0.0.0.0:80 0.0.0.0:*\n" +
			"LISTEN 0 511 0.0.0.0:23 0.0.0.0:*\n"),
		"podman ps":  []byte(`[]`),
		"lastlog -b": []byte("Username Port From Latest\nbob pts/0 Mon Jan  2 08:30:00 +0000 2020\n"),
	}}
	saver := &recordingSaver{}

	bundle, err := Load(context.Background(), Options{
		MappingPath: writeFile(t, "mapping.json", testMapping),
		CatalogPath: writeFile(t, "catalog.json", testCatalog),
		Fixtures:    true,
		Runner:      runner,
		Saver:       saver,
		Exposure: &exposure.Options{
			Keys: exposure.HomeKeys{Homes: []string{home}},
			Now:  func() time.Time { return time.Date(2026, 12, 4, 0, 0, 0, 0, time.UTC) },
		},
	})
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	defer bundle.Close()

	kinds := make(map[string]int)
	for _, finding := range bundle.Findings {
		kinds[finding.Kind]++
	}
	if kinds[exposure.KindTelnet] != 1 || kinds[exposure.KindAllInterfaces] != 1 || kinds[exposure.KindSSHUnused] != 0 {
		t.Fatalf("hallazgos = %+v", bundle.Findings)
	}
	if len(bundle.Warnings) != 0 {
		t.Fatalf("warnings = %v", bundle.Warnings)
	}
	if len(saver.scans) != 1 || len(saver.scans[0].Findings) != 3 {
		t.Fatalf("hallazgos guardados = %+v", saver.scans)
	}
	if !hasFindingKind(saver.scans[0].Findings, store.FindingCVE) {
		t.Fatalf("falta el CVE afectado en el historial: %+v", saver.scans[0].Findings)
	}
}

func TestPrioridadExcluyeNoAfecta(t *testing.T) {
	runner := &fakeRunner{outputs: map[string][]byte{
		"systemctl list-units": []byte(`[{"unit":"apache2.service","description":"Apache"}]`),
		"systemctl show": []byte(`Id=apache2.service
ExecStart={ path=/usr/sbin/apache2 ; argv[]=/usr/sbin/apache2 -k start ; }

`),
		"dpkg-query -W": []byte("apache2\tapache2\t2.4.71-1~deb13u1\n"),
		"dpkg-query -S": []byte("apache2: /usr/sbin/apache2\n"),
		"ss -ltnH":      []byte("LISTEN 0 511 0.0.0.0:80 0.0.0.0:*\n"),
		"podman ps":     []byte(`[]`),
	}}
	catalogPayload := `{
	  "snapshot": "2026-12-03",
	  "products": [{"name": "apache2", "source": "apache2", "installed_version": "2.4.71-1~deb13u1", "reviewed": 2, "affecting": 1}],
	  "cves": [
	    {"cve_id": "CVE-2026-93546", "product": "apache2", "severity": "ALTA", "summary": "no afecta", "fixed_version": "2.4.69-1~deb13u1", "status": "no_afecta", "source": "apache2"},
	    {"cve_id": "CVE-2026-0002", "product": "apache2", "severity": "ALTA", "summary": "afecta", "fixed_version": "2.4.72-1", "status": "afecta", "source": "apache2"}
	  ]
	}`

	bundle, err := Load(context.Background(), Options{
		MappingPath: writeFile(t, "mapping.json", testMapping),
		CatalogPath: writeFile(t, "catalog.json", catalogPayload),
		Fixtures:    true,
		Runner:      runner,
	})
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	defer bundle.Close()

	hasID := func(candidates []priority.Candidate, id string) bool {
		for _, candidate := range candidates {
			if candidate.CVEID == id {
				return true
			}
		}
		return false
	}
	for _, list := range [][]priority.Candidate{bundle.Priority.Actuar, bundle.Priority.Revisar} {
		if hasID(list, "CVE-2026-93546") {
			t.Fatalf("CVE no_afecta en prioridad: %+v", list)
		}
	}
	if !hasID(bundle.Priority.Actuar, "CVE-2026-0002") && !hasID(bundle.Priority.Revisar, "CVE-2026-0002") {
		t.Fatalf("la CVE afecta se perdió: actuar=%+v revisar=%+v", bundle.Priority.Actuar, bundle.Priority.Revisar)
	}

	output := bundle.Output()
	if hasID(output.Priority.Actuar, "CVE-2026-93546") || hasID(output.Priority.Revisar, "CVE-2026-93546") {
		t.Fatalf("Output.Priority incluye no_afecta: %+v", output.Priority)
	}
	if !hasID(output.Priority.Actuar, "CVE-2026-0002") && !hasID(output.Priority.Revisar, "CVE-2026-0002") {
		t.Fatalf("Output.Priority perdió la CVE afecta: %+v", output.Priority)
	}
}

type spyKeys struct {
	calls    int
	warnings []string
}

func (s *spyKeys) Keys(context.Context) ([]exposure.KeyUser, []string) {
	s.calls++
	return []exposure.KeyUser{{User: "bob", Path: "/home/bob/.ssh/authorized_keys", Keys: 1}}, s.warnings
}

type spyAccess struct {
	calls int
}

func (s *spyAccess) LastAccess(context.Context, []string) (exposure.AccessLog, []string) {
	s.calls++
	return exposure.AccessLog{Source: "spy"}, nil
}

func TestDemoNoLeeArchivosReales(t *testing.T) {
	keys := &spyKeys{warnings: []string{
		"SSH: no se pudo leer /root/.ssh/authorized_keys: permiso denegado",
	}}
	access := &spyAccess{}

	bundle, err := Load(context.Background(), Options{
		MappingPath: filepath.Join("..", "..", "demo", "mapping.json"),
		CatalogPath: filepath.Join("..", "..", "demo", "catalog.json"),
		FixturePath: filepath.Join("..", "..", "demo", "host-fixtures.json"),
		Fixtures:    true,
		Exposure: &exposure.Options{
			Keys:   keys,
			Access: access,
		},
	})
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	defer bundle.Close()

	if keys.calls != 0 || access.calls != 0 {
		t.Fatalf("la demo consultó archivos reales: keys=%d access=%d", keys.calls, access.calls)
	}
	for _, warning := range bundle.Warnings {
		if strings.Contains(strings.ToLower(warning), "permiso") ||
			strings.Contains(warning, "SSH:") || strings.Contains(warning, "authorized_keys") {
			t.Fatalf("aviso de permisos del host real en fixtures: %v", bundle.Warnings)
		}
	}

	hasTelnet := false
	hasAllInterfaces := false
	for _, finding := range bundle.Findings {
		if finding.Kind == exposure.KindTelnet && strings.Contains(finding.Evidence, ":23") {
			hasTelnet = true
		}
		if finding.Kind == exposure.KindAllInterfaces {
			hasAllInterfaces = true
		}
		if finding.Kind == exposure.KindSSHUnused {
			t.Fatalf("fixtures no debe derivar SSH sin uso de archivos reales: %+v", finding)
		}
	}
	if !hasTelnet || !hasAllInterfaces {
		t.Fatalf("faltan hallazgos de exposición del fixture: %+v", bundle.Findings)
	}
}

func TestSeveridadFaltanteDesdeMetadatos(t *testing.T) {
	set, err := cvesources.LoadFixtureSet(
		filepath.Join("..", "..", "demo", "circl-fixtures.json"),
		filepath.Join("..", "..", "demo", "euvd-fixtures.json"),
	)
	if err != nil {
		t.Fatalf("LoadFixtureSet: %v", err)
	}
	chain, err := cvesources.Build(cvesources.Config{
		Fixtures: set,
		Order:    []string{cvesources.SourceCIRCL, cvesources.SourceEUVD},
	})
	if err != nil {
		t.Fatalf("Build metadata: %v", err)
	}
	catalogPayload := `{
	  "snapshot": "2026-12-03",
	  "products": [{"name": "samba", "source": "samba", "installed_version": "2:4.22.11+dfsg-0+deb13u1", "reviewed": 1, "affecting": 1}],
	  "cves": [
	    {"cve_id": "CVE-2020-1472", "product": "samba", "severity": "sin dato", "summary": "Zerologon", "fixed_version": "2:4.22.12+dfsg-0+deb13u1", "status": "afecta", "source": "samba"}
	  ]
	}`
	bundle, err := Load(context.Background(), Options{
		MappingPath: filepath.Join("..", "..", "demo", "mapping.json"),
		CatalogPath: writeFile(t, "catalog.json", catalogPayload),
		FixturePath: filepath.Join("..", "..", "demo", "host-fixtures.json"),
		Fixtures:    true,
		Enricher: enrich.New(enrich.Options{
			Fixtures: true,
			KEVPath:  filepath.Join("..", "..", "demo", "kev.json"),
			EPSSPath: filepath.Join("..", "..", "demo", "epss.csv"),
		}),
		Metadata: chain,
	})
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	defer bundle.Close()

	var found *priority.Candidate
	for i := range bundle.Candidates {
		if bundle.Candidates[i].CVEID == "CVE-2020-1472" {
			found = &bundle.Candidates[i]
		}
	}
	if found == nil {
		t.Fatalf("CVE-2020-1472 no está en candidatos: %+v", bundle.Candidates)
	}
	if found.Severity != "CRÍTICA" {
		t.Fatalf("severidad = %q, quiero CRÍTICA (fuentes %+v)", found.Severity, found.SeverityBySource)
	}
	if found.SeverityBySource["circl"] == "" {
		t.Fatalf("sin procedencia de severidad: %+v", found.SeverityBySource)
	}
	if !found.KEV || found.EPSS == nil {
		t.Fatalf("la CVE perdió KEV o EPSS: %+v", found)
	}

	cves, err := bundle.Catalog.ByProducts(context.Background(), []string{"samba"})
	if err != nil || len(cves) != 1 {
		t.Fatalf("catálogo actualizado = %+v, %v", cves, err)
	}
	if cves[0].Severity != "CRÍTICA" || cves[0].SeverityBySource["circl"] == "" {
		t.Fatalf("el catálogo no conserva la severidad resuelta: %+v", cves[0])
	}
	out := bundle.Output()
	foundJSON := false
	for _, candidate := range append(append([]priority.Candidate{}, out.Priority.Actuar...), out.Priority.Revisar...) {
		if candidate.CVEID == "CVE-2020-1472" {
			foundJSON = candidate.Severity == "CRÍTICA" && candidate.SeverityBySource["circl"] != ""
		}
	}
	if !foundJSON {
		t.Fatalf("Output.Priority no muestra la severidad resuelta: %+v", out.Priority)
	}
}

func TestCatalogProductsDelSnapshot(t *testing.T) {
	runner := &fakeRunner{outputs: map[string][]byte{
		"systemctl list-units": []byte(`[{"unit":"apache2.service","description":"Apache"}]`),
		"systemctl show": []byte(`Id=apache2.service
ExecStart={ path=/usr/sbin/apache2 ; argv[]=/usr/sbin/apache2 -k start ; }

`),
		"dpkg-query -W": []byte("apache2\tapache2\t2.4.66-1\n"),
		"dpkg-query -S": []byte("apache2: /usr/sbin/apache2\n"),
		"ss -ltnH":      []byte("LISTEN 0 511 0.0.0.0:80 0.0.0.0:*\n"),
		"podman ps":     []byte(`[]`),
	}}

	bundle, err := Load(context.Background(), Options{
		MappingPath: writeFile(t, "mapping.json", testMapping),
		CatalogPath: writeFile(t, "catalog.json", testCatalog),
		Fixtures:    true,
		Runner:      runner,
	})
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	defer bundle.Close()

	if len(bundle.CatalogProducts) != 1 || bundle.CatalogProducts[0] != "apache2" {
		t.Fatalf("CatalogProducts = %#v, quiero [apache2]", bundle.CatalogProducts)
	}
}
