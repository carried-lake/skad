package inventory

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/fabian/api-noticias-y-cves/internal/discovery"
	"github.com/fabian/api-noticias-y-cves/internal/enrich"
	"github.com/fabian/api-noticias-y-cves/internal/exposure"
)

const windowsFixtureBody = `{
  "host": {"product_name": "Windows 11 Pro", "display_version": "24H2", "build": "26100.1500", "architecture": "x64", "edition": "Professional"},
  "services": [
    {"name": "sshd", "display_name": "OpenSSH SSH Server", "state": "running", "image_path": "C:\\Program Files\\OpenSSH\\sshd.exe", "pid": 1234},
    {"name": "Spooler", "display_name": "Print Spooler", "state": "running", "image_path": "C:\\Windows\\System32\\spoolsv.exe", "pid": 4321}
  ],
  "software": [
    {"name": "OpenSSH for Windows", "version": "9.5.0.0", "publisher": "Microsoft", "install_location": "C:\\Program Files\\OpenSSH"}
  ],
  "listeners": [{"port": 22, "address": "0.0.0.0", "pid": 1234}],
  "warnings": []
}`

const windowsMSRCFixtureBody = `{
  "fetched_at": "2026-12-06T10:00:00Z",
  "vulnerabilities": [
    {"cveNumber": "CVE-2026-0001", "cveTitle": "Windows algo", "severity": "Critical", "baseScore": 9.8}
  ],
  "affected_products": [
    {"cveNumber": "CVE-2026-0001", "baseProductName": "Windows 11 Version 24H2", "architecture": "x64", "fixedBuildNumber": "26100.2000", "article": "5000001"}
  ]
}`

const windowsCatalogBody = `{
  "snapshot": "2026-12-06",
  "products": [{"name": "windows", "source": "catalog", "installed_version": "26100.1500", "reviewed": 1, "affecting": 1}],
  "cves": [
    {"cve_id": "CVE-2026-0002", "product": "windows", "severity": "ALTA", "summary": "catalogo", "fixed_version": "1", "status": "afecta", "source": "catalog"}
  ]
}`

func windowsFixtureFiles(t *testing.T) (string, string) {
	t.Helper()
	dir := t.TempDir()
	windows := filepath.Join(dir, "windows-fixtures.json")
	msrc := filepath.Join(dir, "msrc-fixtures.json")
	if err := os.WriteFile(windows, []byte(windowsFixtureBody), 0o600); err != nil {
		t.Fatalf("windows fixture: %v", err)
	}
	if err := os.WriteFile(msrc, []byte(windowsMSRCFixtureBody), 0o600); err != nil {
		t.Fatalf("msrc fixture: %v", err)
	}
	return windows, msrc
}

func loadWindowsBundle(t *testing.T, mutate func(*Options)) *Bundle {
	t.Helper()
	windows, msrcPath := windowsFixtureFiles(t)
	opts := Options{
		MappingPath:        "../../demo/mapping.json",
		WindowsFixturePath: windows,
		MSRCFixturePath:    msrcPath,
		Fixtures:           true,
		Distro:             discovery.DistroWindows,
		Host:               "win-lab",
		ScannedAt:          time.Date(2026, 12, 6, 18, 0, 0, 0, time.UTC),
	}
	if mutate != nil {
		mutate(&opts)
	}
	bundle, err := Load(context.Background(), opts)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	return bundle
}

func TestOutputWindows(t *testing.T) {
	bundle := loadWindowsBundle(t, nil)
	defer bundle.Close()

	if bundle.Inventory.Distro != discovery.FamilyWindows ||
		bundle.Inventory.PackageBackend != "registry" ||
		bundle.Inventory.PackageSource != discovery.SourceFixtures {
		t.Fatalf("distro/backend/origen = %q/%q/%q",
			bundle.Inventory.Distro, bundle.Inventory.PackageBackend, bundle.Inventory.PackageSource)
	}

	kinds := make(map[string]string)
	for _, service := range bundle.Inventory.All {
		kinds[service.Name] = service.Kind
	}
	if kinds["sshd"] != discovery.KindWindowsService {
		t.Fatalf("sshd kind = %q", kinds["sshd"])
	}
	if kinds["windows"] != discovery.KindWindowsHost {
		t.Fatalf("host kind = %q", kinds["windows"])
	}

	raw, err := json.Marshal(bundle.Output())
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var top map[string]json.RawMessage
	if err := json.Unmarshal(raw, &top); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	want := map[string]string{
		"contract_version": `1`,
		"distro":           `"windows"`,
		"package_backend":  `"registry"`,
		"package_source":   `"fixtures"`,
	}
	for key, value := range want {
		if got := string(top[key]); got != value {
			t.Fatalf("%s = %s, quiero %s: %s", key, got, value, raw)
		}
	}
}

func TestWindowsUsaMSRC(t *testing.T) {
	bundle := loadWindowsBundle(t, nil)
	defer bundle.Close()

	if bundle.Source != SourceMSRC || bundle.Catalog == nil {
		t.Fatalf("origen = %q, catálogo = %v", bundle.Source, bundle.Catalog)
	}
	if bundle.Inventory.Snapshot != "2026-12-06" {
		t.Fatalf("snapshot = %q", bundle.Inventory.Snapshot)
	}
	found := false
	for _, source := range bundle.Sources {
		if source.Name == SourceMSRC {
			found = true
		}
	}
	if !found {
		t.Fatalf("fuentes = %+v, falta msrc", bundle.Sources)
	}
	host := findInventoryService(bundle, "windows")
	if host == nil || !host.Catalog || host.Reviewed != 1 || host.CVEs != 1 {
		t.Fatalf("host = %+v", host)
	}
}

func TestWindowsNoUsaTrivy(t *testing.T) {
	runner := &fakeRunner{outputs: map[string][]byte{}}
	bundle := loadWindowsBundle(t, func(opts *Options) {
		opts.Scanner = failingScanner(runner, t.TempDir())
	})
	defer bundle.Close()

	if bundle.Source != SourceMSRC {
		t.Fatalf("origen = %q, quiero msrc", bundle.Source)
	}
	if warningsContain(bundle.Warnings, "Trivy") {
		t.Fatalf("Windows no debe usar Trivy: %v", bundle.Warnings)
	}
}

func TestWindowsSinMSRCNoCargaDebian(t *testing.T) {
	bundle := loadWindowsBundle(t, func(opts *Options) {
		opts.MSRCFixturePath = filepath.Join(t.TempDir(), "no-existe.json")
	})
	defer bundle.Close()

	if bundle.Catalog != nil || bundle.Source != SourceNone {
		t.Fatalf("catálogo = %v (%q), no debe cargar Debian", bundle.Catalog, bundle.Source)
	}
	if !warningsContain(bundle.Warnings, "MSRC") {
		t.Fatalf("falta el warning de MSRC: %v", bundle.Warnings)
	}
	for _, service := range bundle.Inventory.All {
		if service.Catalog {
			t.Fatalf("servicio con catálogo inventado: %+v", service)
		}
	}
}

func TestWindowsCatalogoExplicito(t *testing.T) {
	bundle := loadWindowsBundle(t, func(opts *Options) {
		opts.CatalogPath = writeFile(t, "catalog-windows.json", windowsCatalogBody)
		opts.CatalogExplicit = true
	})
	defer bundle.Close()

	if bundle.Source != SourceCatalog || bundle.Catalog == nil {
		t.Fatalf("origen = %q, catálogo = %v", bundle.Source, bundle.Catalog)
	}
	if !warningsContain(bundle.Warnings, "explícito") {
		t.Fatalf("falta el warning del catálogo externo: %v", bundle.Warnings)
	}
	host := findInventoryService(bundle, "windows")
	if host == nil || !host.Catalog || host.CVEs != 1 {
		t.Fatalf("host = %+v", host)
	}
}

func TestEnrichConservaFuentesAnteriores(t *testing.T) {
	bundle := loadWindowsBundle(t, func(opts *Options) {
		opts.Enricher = enrich.New(enrich.Options{
			Fixtures: true,
			KEVPath:  filepath.Join("..", "..", "demo", "kev.json"),
			EPSSPath: filepath.Join("..", "..", "demo", "epss.csv"),
		})
	})
	defer bundle.Close()

	names := make(map[string]bool)
	for _, source := range bundle.Sources {
		names[source.Name] = true
	}
	for _, want := range []string{SourceMSRC, "kev", "epss"} {
		if !names[want] {
			t.Fatalf("fuentes = %+v, falta %s", bundle.Sources, want)
		}
	}
}

type countingRunner struct {
	calls int
}

func (c *countingRunner) Run(ctx context.Context, name string, args ...string) ([]byte, error) {
	c.calls++
	return nil, errors.New("no debía ejecutar comandos del host: " + name)
}

func TestInventoryWindowsFixturesDeterminista(t *testing.T) {
	runner := &countingRunner{}
	opts := Options{
		MappingPath:        "../../demo/mapping.json",
		WindowsFixturePath: "../../demo/windows-fixtures.json",
		MSRCFixturePath:    "../../demo/msrc-fixtures.json",
		Fixtures:           true,
		Distro:             discovery.DistroWindows,
		Runner:             runner,
		Exposure:           &exposure.Options{},
		Host:               "win-lab",
		ScannedAt:          time.Date(2026, 12, 6, 18, 0, 0, 0, time.UTC),
	}

	first, err := Load(context.Background(), opts)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	defer first.Close()
	second, err := Load(context.Background(), opts)
	if err != nil {
		t.Fatalf("Load segunda vez: %v", err)
	}
	defer second.Close()

	if runner.calls != 0 {
		t.Fatalf("la demo Windows ejecutó %d comandos del host", runner.calls)
	}
	if first.Inventory.Distro != discovery.FamilyWindows ||
		first.Inventory.PackageBackend != "registry" ||
		first.Inventory.PackageSource != discovery.SourceFixtures {
		t.Fatalf("distro/backend/origen = %q/%q/%q",
			first.Inventory.Distro, first.Inventory.PackageBackend, first.Inventory.PackageSource)
	}
	if findInventoryService(first, "sshd") == nil || findInventoryService(first, "windows") == nil {
		t.Fatalf("inventario = %+v", first.Inventory.All)
	}

	firstJSON, _ := json.Marshal(first.Output())
	secondJSON, _ := json.Marshal(second.Output())
	if string(firstJSON) != string(secondJSON) {
		t.Fatalf("el inventario Windows no es determinista:\n%s\n%s", firstJSON, secondJSON)
	}
}

func TestDemoWindowsPriorizaCVE(t *testing.T) {
	bundle, err := Load(context.Background(), Options{
		MappingPath:        "../../demo/mapping.json",
		WindowsFixturePath: "../../demo/windows-fixtures.json",
		MSRCFixturePath:    "../../demo/msrc-fixtures.json",
		Fixtures:           true,
		Distro:             discovery.DistroWindows,
		Exposure:           &exposure.Options{},
		Host:               "win-lab",
		ScannedAt:          time.Date(2026, 12, 6, 18, 0, 0, 0, time.UTC),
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

	found := false
	for _, candidate := range bundle.Priority.Actuar {
		if candidate.CVEID != "CVE-2026-0001" {
			continue
		}
		found = true
		if !candidate.KEV {
			t.Fatalf("CVE-2026-0001 sin KEV: %+v", candidate)
		}
		if candidate.EPSS == nil {
			t.Fatalf("CVE-2026-0001 sin EPSS: %+v", candidate)
		}
		if !candidate.Exposed {
			t.Fatalf("CVE-2026-0001 no marcada expuesta: %+v", candidate)
		}
	}
	if !found {
		t.Fatalf("CVE-2026-0001 no está en Actuar ahora: %+v", bundle.Priority.Actuar)
	}
}

func TestWindowsRealFueraDeWindowsFalla(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("corre solo fuera de Windows")
	}
	_, err := Load(context.Background(), Options{
		MappingPath: "../../demo/mapping.json",
		Distro:      discovery.DistroWindows,
	})
	if err == nil {
		t.Fatal("un descubrimiento Windows real fuera de Windows debe fallar")
	}
	if !strings.Contains(err.Error(), "fixtures") {
		t.Fatalf("error poco accionable: %v", err)
	}
}

func findInventoryService(bundle *Bundle, name string) *discovery.Service {
	for i := range bundle.Inventory.All {
		if bundle.Inventory.All[i].Name == name {
			return &bundle.Inventory.All[i]
		}
	}
	return nil
}
